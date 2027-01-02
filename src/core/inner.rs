use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll},
};

use futures::future::Either;
use random_access_storage::BoxFuture;
use std::sync::Mutex;
use tracing::instrument;

use crate::{
    bitfield::Bitfield,
    common::{BitfieldUpdate, HypercoreError, NodeByteRange, StoreInfo, ValuelessProof},
    crypto::{Manifest, PartialKeypair, Verifier, generate_signing_key},
    data::BlockStore,
    oplog::{Header, MAX_OPLOG_ENTRIES_BYTE_SIZE, Oplog, OplogCreateHeaderOutcome},
    storage::Storage,
    tree::{MerkleTree, MerkleTreeChangeset},
};
use hypercore_schema::{Proof, RequestBlock, RequestSeek, RequestUpgrade};

use super::{AppendOutcome, HypercoreOptions, Info, WhenMissing};

#[derive(Debug)]
pub(crate) struct HypercoreInnerInner {
    pub(crate) storage: Storage,
    pub(crate) oplog: Oplog,
    pub(crate) tree: MerkleTree,
    pub(crate) block_store: BlockStore,
    pub(crate) bitfield: Bitfield,
    pub(crate) skip_flush_count: u8,
    pub(crate) header: Header,
    /// Signs and verifies by the header's key and manifest. Missing until the manifest is known.
    pub(crate) verifier: Option<Verifier>,
    pub(crate) events: crate::replication::events::Events,
    /// Held by a [`VerifyAndApplyProofFuture`] from checking that its verified changeset still
    /// applies until it is committed, so two proofs (say, the same upgrade from two peers)
    /// can't both pass the check and then collide at commit after writing the oplog. JS's
    /// `_verifyExclusive` holds `core._mutex` the same way. Held throughout by everything else that
    /// writes to the core (append, clear, make read-only), so changes at the same time queue.
    pub(crate) apply_lock: Arc<futures::lock::Mutex<()>>,
}

/// The header a new core starts with: a replica that knows nothing but its `key` if given,
/// otherwise compat unless `manifest` is given. With a `manifest` and no `key_pair` the core is
/// read-only, as is one whose manifest has no signer and so takes no key pair.
fn new_header(
    key: Option<[u8; 32]>,
    key_pair: Option<PartialKeypair>,
    manifest: Option<Manifest>,
) -> Result<Header, HypercoreError> {
    if let Some(key) = key {
        if key_pair.is_some() || manifest.is_some() {
            return Err(HypercoreError::BadArgument {
                context: "A key can not be used together with a key pair or manifest".to_string(),
            });
        }
        return Ok(Header::from_key(key));
    }
    let Some(manifest) = manifest else {
        return Ok(Header::compat(key_pair.unwrap_or_else(|| {
            let signing_key = generate_signing_key();
            PartialKeypair {
                public: signing_key.verifying_key(),
                secret: Some(signing_key),
            }
        })));
    };
    let verifier = Verifier::new(&manifest.hash()?, &manifest)?;
    let key_pair = match key_pair {
        Some(key_pair) => {
            verifier.check_signer_is_sufficient(&key_pair.public)?;
            Some(key_pair)
        }
        None => verifier.only_signer().map(|public| PartialKeypair {
            public,
            secret: None,
        }),
    };
    Ok(Header::with_manifest(manifest, key_pair)?)
}

/// A manifest that a peer supplied for a core made from just its key.
#[derive(Debug)]
pub(crate) struct LearnedManifest {
    manifest: Manifest,
    verifier: Verifier,
}

impl HypercoreInnerInner {
    pub(crate) async fn new(
        storage: Storage,
        options: HypercoreOptions,
    ) -> Result<Self, HypercoreError> {
        let must_store_requested_core = options.key.is_some() || options.manifest.is_some();
        let new_header = if options.open {
            if must_store_requested_core || options.key_pair.is_some() {
                return Err(HypercoreError::BadArgument {
                    context: "Key, key pair or manifest can not be used when building an \
                              openable hypercore"
                        .to_string(),
                });
            }
            None
        } else {
            Some(new_header(options.key, options.key_pair, options.manifest)?)
        };

        // Open/create oplog
        let mut oplog_open_outcome = match Oplog::open(new_header.as_ref(), None)? {
            Either::Right(value) => value,
            Either::Left(instruction) => {
                let info = storage.read_info(instruction).await?;
                match Oplog::open(new_header.as_ref(), Some(info))? {
                    Either::Right(value) => value,
                    Either::Left(_) => {
                        return Err(HypercoreError::InvalidOperation {
                            context: "Could not open oplog".to_string(),
                        });
                    }
                }
            }
        };
        let header = &oplog_open_outcome.header;
        if must_store_requested_core && new_header.is_some_and(|new| new.key != header.key) {
            return Err(HypercoreError::BadArgument {
                context: "Another hypercore than the requested one is stored here".to_string(),
            });
        }
        let verifier = header
            .manifest
            .as_ref()
            .map(|manifest| Verifier::new(&header.key, manifest))
            .transpose()?;
        storage
            .flush_infos(Vec::from(oplog_open_outcome.infos_to_flush))
            .await?;

        // Open/create tree
        let mut tree = match MerkleTree::open(
            &oplog_open_outcome.header.tree,
            None,
            #[cfg(feature = "cache")]
            &options.node_cache_options,
        )? {
            Either::Right(value) => value,
            Either::Left(instructions) => {
                let infos = storage.read_infos(Vec::from(instructions)).await?;
                match MerkleTree::open(
                    &oplog_open_outcome.header.tree,
                    Some(&infos),
                    #[cfg(feature = "cache")]
                    &options.node_cache_options,
                )? {
                    Either::Right(value) => value,
                    Either::Left(_) => {
                        return Err(HypercoreError::InvalidOperation {
                            context: "Could not open tree".to_string(),
                        });
                    }
                }
            }
        };

        // Create block store instance
        let block_store = BlockStore::default();

        // Open bitfield
        let mut bitfield = match Bitfield::open(None) {
            Either::Right(value) => value,
            Either::Left(instruction) => {
                let info = storage.read_info(instruction).await?;
                match Bitfield::open(Some(info)) {
                    Either::Right(value) => value,
                    Either::Left(instruction) => {
                        let info = storage.read_info(instruction).await?;
                        match Bitfield::open(Some(info)) {
                            Either::Right(value) => value,
                            Either::Left(_) => {
                                return Err(HypercoreError::InvalidOperation {
                                    context: "Could not open bitfield".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        };

        // Process entries stored only to the oplog and not yet flushed into bitfield or tree
        if let Some(entries) = oplog_open_outcome.entries {
            for entry in entries.iter() {
                for node in &entry.tree_nodes {
                    tree.add_node(node.clone());
                }

                if let Some(bitfield_update) = &entry.bitfield {
                    bitfield.update(bitfield_update);
                    update_contiguous_length(
                        &mut oplog_open_outcome.header,
                        &bitfield,
                        bitfield_update,
                    );
                }
                if let Some(tree_upgrade) = &entry.tree_upgrade {
                    let mut changeset =
                        match tree.truncate(tree_upgrade.length, tree_upgrade.fork, None)? {
                            Either::Right(value) => value,
                            Either::Left(instructions) => {
                                let infos = storage.read_infos(Vec::from(instructions)).await?;
                                match tree.truncate(
                                    tree_upgrade.length,
                                    tree_upgrade.fork,
                                    Some(&infos),
                                )? {
                                    Either::Right(value) => value,
                                    Either::Left(_) => {
                                        return Err(HypercoreError::InvalidOperation {
                                            context: format!(
                                                "Could not truncate tree to length {}",
                                                tree_upgrade.length
                                            ),
                                        });
                                    }
                                }
                            }
                        };
                    changeset.ancestors = tree_upgrade.ancestors;
                    changeset.hash = Some(changeset.hash());
                    changeset.signature = Some(tree_upgrade.signature.clone());

                    oplog_open_outcome.oplog.update_header_with_changeset(
                        &changeset,
                        None,
                        &mut oplog_open_outcome.header,
                    )?;

                    tree.commit(changeset)?;
                }
            }
        }

        let oplog = oplog_open_outcome.oplog;
        let header = oplog_open_outcome.header;

        Ok(Self {
            storage,
            oplog,
            tree,
            block_store,
            bitfield,
            header,
            verifier,
            skip_flush_count: 0,
            events: crate::replication::events::Events::new(),
            apply_lock: Arc::new(futures::lock::Mutex::new(())),
        })
    }

    pub(crate) fn info(&self) -> Info {
        Info {
            length: self.tree.length,
            byte_length: self.tree.byte_length,
            contiguous_length: self.header.hints.contiguous_length,
            fork: self.tree.fork,
            writeable: self
                .key_pair()
                .is_some_and(|key_pair| key_pair.secret.is_some()),
        }
    }

    pub(crate) fn key_pair(&self) -> Option<&PartialKeypair> {
        self.header.key_pair.as_ref()
    }

    /// What `proof` says about a core whose manifest is not known yet. A peer that sends an
    /// upgrade without a manifest has a compat core, as in JS.
    ///
    /// The manifest belongs to this core: its hash, or its signer, is the core's key. Without one
    /// from the peer that the core is compat is only a guess, right if the upgrade's signature
    /// verifies.
    fn manifest_from_proof(
        &self,
        proof: &Proof,
    ) -> Result<Option<LearnedManifest>, HypercoreError> {
        if self.verifier.is_some() {
            return Ok(None);
        }
        let manifest = match &proof.manifest {
            Some(manifest) => manifest.clone(),
            None if proof.upgrade.is_some() => Manifest::compat_signer(self.header.key),
            None => return Ok(None),
        };
        let verifier = Verifier::new(&self.header.key, &manifest)?;
        Ok(Some(LearnedManifest { manifest, verifier }))
    }

    /// Keep a manifest learned from a verified proof, and write it to storage.
    fn set_manifest(&mut self, learned: LearnedManifest) -> BoxFuture<Result<(), HypercoreError>> {
        self.header.manifest = Some(learned.manifest);
        self.verifier = Some(learned.verifier);
        self.flush_bitfield_and_tree_and_oplog(false)
    }

    /// The core's key: the signer's public key for a compat core, the manifest hash otherwise.
    pub(crate) fn key(&self) -> [u8; 32] {
        self.header.key
    }

    #[instrument(ret, skip(self))]
    pub(crate) fn has(&self, index: u64) -> bool {
        self.bitfield.get(index)
    }

    pub(crate) fn event_subscribe(
        &self,
    ) -> async_broadcast::Receiver<crate::replication::events::Event> {
        self.events.channel.new_receiver()
    }

    pub(crate) fn append_outcome(&self) -> AppendOutcome {
        AppendOutcome {
            length: self.tree.length,
            byte_length: self.tree.byte_length,
        }
    }

    pub(crate) fn should_flush_bitfield_and_tree_and_oplog(&mut self) -> bool {
        if self.skip_flush_count == 0
            || self.oplog.entries_byte_length >= MAX_OPLOG_ENTRIES_BYTE_SIZE
        {
            self.skip_flush_count = 3;
            true
        } else {
            self.skip_flush_count -= 1;
            false
        }
    }

    pub(crate) fn flush_bitfield_and_tree_and_oplog(
        &mut self,
        clear_traces: bool,
    ) -> BoxFuture<Result<(), HypercoreError>> {
        let mut infos = vec![];
        infos.extend(self.bitfield.flush());
        let tree_flush = self.tree.flush();
        infos.extend(tree_flush.infos);
        match self.oplog.flush(&self.header, clear_traces) {
            Ok(opinfo) => infos.extend(opinfo),
            Err(e) => return Box::pin(async { Err(e) }),
        }

        let write = self.storage.flush_infos(infos);
        Box::pin(async move {
            write.await?;
            tree_flush
                .written
                .store(true, std::sync::atomic::Ordering::Release);
            Ok(())
        })
    }
}

/// Shared slot for a background replicator, driven whenever `Hypercore::get` polls.
pub(crate) type BackgroundFuture = Arc<
    Mutex<Option<Pin<Box<dyn std::future::Future<Output = Result<(), HypercoreError>> + Send>>>>,
>;

/// Directory of the peers currently replicating this core.
///
/// Each entry is owned by the `ChannelState` that writes it, so a `Weak` that no longer
/// upgrades means that channel is gone. Dead entries are pruned whenever the list is read.
pub(crate) type PeerRegistry = Arc<Mutex<Vec<Weak<crate::replication::PeerSyncState>>>>;

/// The ranges being downloaded, one per live [`crate::replication::Download`]. A `Weak` that no
/// longer upgrades means its download was dropped. Dead entries are pruned whenever it is read.
pub(crate) type DownloadRangeRegistry =
    Arc<Mutex<Vec<Weak<crate::replication::download::DownloadRange>>>>;

/// Block requests on the wire, across every peer, keyed by block index, so each block is
/// requested from one peer at a time. The value is the requesting peer. When that peer's
/// channel goes away its `Weak` dies, and the block can be requested from another peer.
pub(crate) type BlockRequestsInFlight =
    Arc<Mutex<std::collections::BTreeMap<u64, BlockRequestClaim>>>;

/// Who has a block request on the wire, and since when. See [`BlockRequestsInFlight`].
#[derive(Debug)]
pub(crate) struct BlockRequestClaim {
    pub(crate) owner: Weak<crate::replication::PeerSyncState>,
    pub(crate) claimed_at: std::time::Instant,
}

/// Describe who holds the request for block `index`, for a log line about a block that is not
/// arriving.
pub(crate) fn describe_block_request_claim(
    block_requests_in_flight: &BlockRequestsInFlight,
    index: u64,
) -> String {
    let in_flight = block_requests_in_flight.lock().unwrap();
    match in_flight.get(&index) {
        None => "no peer has a request for it on the wire".to_string(),
        Some(claim) => match claim.owner.upgrade() {
            Some(owner) => format!(
                "peer {} has had a request for it on the wire for {:?}",
                owner.peer_id,
                claim.claimed_at.elapsed()
            ),
            None => format!(
                "it was requested from a peer that has gone away, {:?} ago",
                claim.claimed_at.elapsed()
            ),
        },
    }
}

/// What [`poll_attached_replicator`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachedReplicatorState {
    /// Nothing attached: replication, if any, is driven elsewhere.
    NoneAttached,
    /// Attached and still running.
    Running,
    /// Attached and has now run to completion: all its connections closed. It is removed.
    Finished,
}

/// Drive the replicator attached with [`crate::Hypercore::attach_replicator`], if any, for a
/// future that is waiting on replication (`get`, `update`, `Download::done`).
pub(crate) fn poll_attached_replicator(
    background: &BackgroundFuture,
    cx: &mut Context<'_>,
) -> Result<AttachedReplicatorState, HypercoreError> {
    let mut background = background.lock().unwrap();
    let Some(fut) = background.as_mut() else {
        return Ok(AttachedReplicatorState::NoneAttached);
    };
    match fut.as_mut().poll(cx) {
        Poll::Ready(Ok(())) => {
            *background = None;
            Ok(AttachedReplicatorState::Finished)
        }
        Poll::Ready(Err(e)) => Err(e),
        Poll::Pending => Ok(AttachedReplicatorState::Running),
    }
}

pub(crate) struct HypercoreInner {
    pub(crate) inner: Arc<Mutex<HypercoreInnerInner>>,
    /// Replicator driven in-band by any `Hypercore::get` that must wait for a block.
    pub(crate) background: BackgroundFuture,
    /// Observers of every connected peer's sync state. Read by `Hypercore::update`.
    pub(crate) peers: PeerRegistry,
    /// Ranges replicators should fetch. Written by `Hypercore::download`.
    pub(crate) download_ranges: DownloadRangeRegistry,
    /// Block requests on the wire across all peers.
    pub(crate) block_requests_in_flight: BlockRequestsInFlight,
}

impl std::fmt::Debug for HypercoreInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HypercoreInner").finish_non_exhaustive()
    }
}

impl Clone for HypercoreInner {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            background: self.background.clone(),
            peers: self.peers.clone(),
            download_ranges: self.download_ranges.clone(),
            block_requests_in_flight: self.block_requests_in_flight.clone(),
        }
    }
}

impl HypercoreInner {
    pub(crate) async fn new(
        storage: Storage,
        options: HypercoreOptions,
    ) -> Result<Self, HypercoreError> {
        Ok(Self {
            inner: Arc::new(Mutex::new(
                HypercoreInnerInner::new(storage, options).await?,
            )),
            background: Arc::new(Mutex::new(None)),
            peers: Arc::new(Mutex::new(Vec::new())),
            download_ranges: Arc::new(Mutex::new(Vec::new())),
            block_requests_in_flight: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
        })
    }
    pub(crate) fn info(&self) -> Info {
        self.inner.lock().unwrap().info()
    }
    pub(crate) fn key_pair(&self) -> Option<PartialKeypair> {
        self.inner.lock().unwrap().key_pair().cloned()
    }
    pub(crate) fn manifest(&self) -> Option<Manifest> {
        self.inner.lock().unwrap().header.manifest.clone()
    }
    /// The manifest, if peers need it to verify this core. For a compat core its key is enough.
    pub(crate) fn manifest_needed_by_peers(&self) -> Option<Manifest> {
        let inner = self.inner.lock().unwrap();
        let manifest = inner.header.manifest.as_ref()?;
        (!manifest.is_compat(&inner.header.key)).then(|| manifest.clone())
    }
    pub(crate) fn key(&self) -> [u8; 32] {
        self.inner.lock().unwrap().key()
    }

    pub(crate) fn has(&self, index: u64) -> bool {
        self.inner.lock().unwrap().has(index)
    }

    pub(crate) fn event_subscribe(
        &self,
    ) -> async_broadcast::Receiver<crate::replication::events::Event> {
        self.inner.lock().unwrap().event_subscribe()
    }

    /// Best-effort broadcast of a core event. See [`crate::replication::events::Events::send`].
    pub(crate) fn send_event<T: Into<crate::replication::events::Event>>(&self, event: T) {
        let _ = self.inner.lock().unwrap().events.send(event);
    }

    /// Start observing `peer`'s sync state. The caller keeps the only strong reference.
    pub(crate) fn register_peer(&self, peer: &Arc<crate::replication::PeerSyncState>) {
        let mut peers = self.peers.lock().unwrap();
        peers.retain(|p| p.strong_count() > 0);
        peers.push(Arc::downgrade(peer));
    }

    /// The peers still replicating this core, pruning any whose channel has gone away.
    pub(crate) fn peers(&self) -> Vec<Arc<crate::replication::PeerSyncState>> {
        let mut peers = self.peers.lock().unwrap();
        peers.retain(|p| p.strong_count() > 0);
        peers.iter().filter_map(Weak::upgrade).collect()
    }

    /// Start downloading `range`, for as long as the caller holds it, and wake replicators
    /// so they start requesting its blocks.
    pub(crate) fn register_download_range(
        &self,
        range: &Arc<crate::replication::download::DownloadRange>,
    ) {
        {
            let mut ranges = self.download_ranges.lock().unwrap();
            ranges.retain(|r| r.strong_count() > 0);
            ranges.push(Arc::downgrade(range));
        }
        self.send_event(crate::replication::events::DownloadRequested {});
    }

    /// The ranges still being downloaded, oldest first, pruning dropped ones.
    pub(crate) fn download_ranges(&self) -> Vec<Arc<crate::replication::download::DownloadRange>> {
        let mut ranges = self.download_ranges.lock().unwrap();
        ranges.retain(|r| r.strong_count() > 0);
        ranges.iter().filter_map(Weak::upgrade).collect()
    }

    /// The runs of blocks stored locally, as `(start, length)`, within the verified length.
    pub(crate) fn local_block_runs(&self) -> Vec<(u64, u64)> {
        let inner = self.inner.lock().unwrap();
        let length = inner.tree.length;
        let mut runs = Vec::new();
        let mut from = 0;
        while from < length {
            let Some(run_start) = inner.bitfield.first_set_at_or_after(from) else {
                break;
            };
            if run_start >= length {
                break;
            }
            let run_end = inner
                .bitfield
                .first_unset_at_or_after(run_start)
                .min(length);
            runs.push((run_start, run_end - run_start));
            from = run_end;
        }
        runs
    }

    /// The first block at or after `index` that is not stored locally.
    pub(crate) fn first_missing_block_at_or_after(&self, index: u64) -> u64 {
        self.inner
            .lock()
            .unwrap()
            .bitfield
            .first_unset_at_or_after(index)
    }

    /// Claim `index` for a request to `peer`. Returns `false` if another live peer already
    /// has it on the wire.
    pub(crate) fn try_claim_block_request(
        &self,
        index: u64,
        peer: &Arc<crate::replication::PeerSyncState>,
    ) -> bool {
        let mut in_flight = self.block_requests_in_flight.lock().unwrap();
        if in_flight
            .get(&index)
            .is_some_and(|claim| claim.owner.strong_count() > 0)
        {
            return false;
        }
        tracing::trace!(index, peer_id = peer.peer_id, "claim block request");
        in_flight.insert(
            index,
            BlockRequestClaim {
                owner: Arc::downgrade(peer),
                claimed_at: std::time::Instant::now(),
            },
        );
        true
    }

    /// Release `peer`'s claim on `index`, once the block is stored, the peer cannot serve it, or the
    /// request was not sent. A claim held by another peer is left alone.
    pub(crate) fn release_block_request(
        &self,
        index: u64,
        peer: &Arc<crate::replication::PeerSyncState>,
    ) {
        let mut in_flight = self.block_requests_in_flight.lock().unwrap();
        if in_flight
            .get(&index)
            .is_some_and(|claim| std::ptr::eq(claim.owner.as_ptr(), Arc::as_ptr(peer)))
            && let Some(claim) = in_flight.remove(&index)
        {
            tracing::trace!(
                index,
                peer_id = peer.peer_id,
                held_for = ?claim.claimed_at.elapsed(),
                "release block request"
            );
        }
    }
    pub(crate) fn append_outcome(&self) -> AppendOutcome {
        self.inner.lock().unwrap().append_outcome()
    }
    pub(crate) fn should_flush_bitfield_and_tree_and_oplog(&self) -> bool {
        self.inner
            .lock()
            .unwrap()
            .should_flush_bitfield_and_tree_and_oplog()
    }
    pub(crate) fn flush_bitfield_and_tree_and_oplog(
        &self,
        clear_traces: bool,
    ) -> BoxFuture<Result<(), HypercoreError>> {
        self.inner
            .lock()
            .unwrap()
            .flush_bitfield_and_tree_and_oplog(clear_traces)
    }

    pub(crate) fn missing_nodes_from_merkle_tree_index(
        &self,
        merkle_tree_index: u64,
    ) -> MissingNodesFuture {
        MissingNodesFuture {
            inner: self.inner.clone(),
            merkle_tree_index,
            infos: Vec::new(),
            pending_read: None,
        }
    }
    pub(crate) fn verify_and_apply_proof(&self, proof: Proof) -> VerifyAndApplyProofFuture {
        VerifyAndApplyProofFuture {
            inner: self.inner.clone(),
            proof,
            changeset: None,
            bitfield_update: None,
            pending_header: None,
            verify_fut: None,
            apply_lock_fut: None,
            _apply_guard: None,
            learned_manifest: None,
            flush_manifest_fut: None,
            byte_offset_infos: Vec::new(),
            byte_offset_read_fut: None,
            flush_block_fut: None,
            flush_oplog_fut: None,
            flush_all_fut: None,
        }
    }

    /// Where the block at `index` starts in the data store. For the core's length, where the next
    /// block will start.
    pub(crate) async fn byte_offset(&self, index: u64) -> Result<u64, HypercoreError> {
        let read_nodes = {
            let inner = self.inner.lock().unwrap();
            if index == inner.tree.length {
                return Ok(inner.tree.byte_length);
            }
            match inner.tree.byte_offset(index, None)? {
                Either::Right(byte_offset) => return Ok(byte_offset),
                Either::Left(instructions) => {
                    inner.storage.read_infos_to_vec(Vec::from(instructions))
                }
            }
        };
        let nodes = read_nodes.await?;
        match self
            .inner
            .lock()
            .unwrap()
            .tree
            .byte_offset(index, Some(&nodes))?
        {
            Either::Right(byte_offset) => Ok(byte_offset),
            Either::Left(_) => Err(HypercoreError::InvalidOperation {
                context: format!("Could not read offset for index {index} from tree"),
            }),
        }
    }

    /// What the tree was at an earlier `length`, on the current fork. Changes nothing.
    pub(crate) async fn tree_truncated_to(
        &self,
        length: u64,
    ) -> Result<MerkleTreeChangeset, HypercoreError> {
        let (fork, read_nodes) = {
            let inner = self.inner.lock().unwrap();
            let tree = &inner.tree;
            if length > tree.length {
                return Err(HypercoreError::BadArgument {
                    context: format!("The core has {} blocks, fewer than {length}", tree.length),
                });
            }
            match tree.truncate(length, tree.fork, None)? {
                Either::Right(truncated) => return Ok(truncated),
                Either::Left(instructions) => (
                    tree.fork,
                    inner.storage.read_infos_to_vec(Vec::from(instructions)),
                ),
            }
        };
        let nodes = read_nodes.await?;
        match (self.inner.lock().unwrap().tree).truncate(length, fork, Some(&nodes))? {
            Either::Right(truncated) => Ok(truncated),
            Either::Left(_) => Err(HypercoreError::InvalidOperation {
                context: format!("Could not read the tree at length {length}"),
            }),
        }
    }

    pub(crate) fn get(
        &self,
        index: u64,
        when_missing: WhenMissing,
        timeout: Option<std::time::Duration>,
    ) -> GetFuture {
        GetFuture {
            inner: self.inner.clone(),
            index,
            when_missing,
            timeout,
            byte_range_fut: None,
            byte_range: None,
            block_read_fut: None,
            background: self.background.clone(),
            waiting: None,
            timeout_sleep: None,
            block_requests_in_flight: self.block_requests_in_flight.clone(),
        }
    }

    pub(crate) fn create_proof(
        &self,
        block: Option<RequestBlock>,
        hash: Option<RequestBlock>,
        seek: Option<RequestSeek>,
        upgrade: Option<RequestUpgrade>,
    ) -> CreateProofFuture {
        CreateProofFuture {
            inner: self.inner.clone(),
            block,
            hash,
            seek,
            upgrade,
            valueless_proof_fut: None,
            valueless_proof: None,
            get_fut: None,
        }
    }
}

pub(crate) struct CreateProofFuture {
    inner: Arc<Mutex<HypercoreInnerInner>>,
    block: Option<RequestBlock>,
    hash: Option<RequestBlock>,
    seek: Option<RequestSeek>,
    upgrade: Option<RequestUpgrade>,
    // Phase 1: build the proof structure (without block data)
    valueless_proof_fut: Option<ValuelessProofFuture>,
    valueless_proof: Option<ValuelessProof>,
    // Phase 2: fetch the block value (only when proof.block is Some)
    get_fut: Option<GetFuture>,
}

impl Future for CreateProofFuture {
    type Output = Result<Option<Proof>, HypercoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        loop {
            // Phase 2: fetch block value.
            if let Some(fut) = this.get_fut.as_mut() {
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(data)) => {
                        this.get_fut = None;
                        let vp = this.valueless_proof.take().unwrap();
                        return match data {
                            // Block not present locally — can't serve the proof.
                            None => Poll::Ready(Ok(None)),
                            Some(bytes) => {
                                Poll::Ready(Ok(Some(vp.into_proof(Some(bytes.into_vec())))))
                            }
                        };
                    }
                }
            }

            // Phase 1: build the valueless proof.
            if let Some(fut) = this.valueless_proof_fut.as_mut() {
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(vp)) => {
                        this.valueless_proof_fut = None;
                        if let Some(block) = vp.block.as_ref() {
                            let index = block.index;
                            this.valueless_proof = Some(vp);
                            this.get_fut = Some(GetFuture {
                                inner: this.inner.clone(),
                                index,
                                // CreateProofFuture serves local data only; never waits.
                                when_missing: WhenMissing::ReturnNone,
                                timeout: None,
                                byte_range_fut: None,
                                byte_range: None,
                                block_read_fut: None,
                                background: Arc::new(Mutex::new(None)),
                                waiting: None,
                                timeout_sleep: None,
                                // Never waits, so never times out.
                                block_requests_in_flight: Default::default(),
                            });
                            continue;
                        }
                        return Poll::Ready(Ok(Some(vp.into_proof(None))));
                    }
                }
            }

            // Initial: start the valueless proof future.
            this.valueless_proof_fut = Some(ValuelessProofFuture::new(
                this.inner.clone(),
                this.block.take(),
                this.hash.take(),
                this.seek.take(),
                this.upgrade.take(),
                Vec::new(),
                None,
            ));
        }
    }
}

pub(crate) struct GetFuture {
    inner: Arc<Mutex<HypercoreInnerInner>>,
    index: u64,
    when_missing: WhenMissing,
    /// See [`GetOptions::timeout`](super::GetOptions::timeout).
    timeout: Option<std::time::Duration>,
    // Phase 1: resolve byte range
    byte_range_fut: Option<ByteRangeFuture>,
    // Phase 2: read block from storage (only needed if block_store has no cached value)
    byte_range: Option<NodeByteRange>,
    block_read_fut: Option<BoxFuture<Result<StoreInfo, HypercoreError>>>,
    // Replication: drive the background replicator while waiting for this block.
    background: BackgroundFuture,
    waiting: Option<async_broadcast::Receiver<crate::replication::events::Event>>,
    /// Started on the first miss, from `timeout`.
    timeout_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// For saying who holds the block's request when the wait times out.
    block_requests_in_flight: BlockRequestsInFlight,
}

impl GetFuture {
    /// Drive the background replicator, if one is attached, and wait for an event that could
    /// mean the block is now obtainable. Returns `Poll::Pending` in every non-error case, having
    /// woken itself on such an event so `poll` re-checks the bitfield.
    ///
    /// The events that count:
    /// - `Have`: data arrived (by replication or a local append), maybe this block. Only a
    ///   re-check: the request already sent stands, so nothing is re-emitted. Re-emitting `Get`
    ///   on every `Have` made requests grow exponentially while downloading, since every reply
    ///   is itself a `Have`: each block was requested about twice as often as the one before,
    ///   and the duplicate replies queued ahead of the one that mattered.
    /// - `DataUpgrade`: the verified tree grew, so a block past the old length may now be
    ///   requestable. Clears `waiting`, so `poll` re-emits `Get`.
    /// - `PeerSync`: a peer registered or synchronized, or a replicator was attached. A `Get`
    ///   emitted before that peer existed went unheard, so it is re-emitted as for
    ///   `DataUpgrade`.
    /// - `BlockRequestReleased`: a peer answered `NoData` or timed out, and the replicators
    ///   that skipped this block while that peer held its request have dropped it from their
    ///   queues. Re-emitted as for `DataUpgrade`.
    fn poll_background_and_wait(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), HypercoreError>> {
        use crate::replication::events::Event;
        use futures::Stream as _;

        // Its connections closing is no reason to stop. Keep waiting, like JS: another peer
        // may appear.
        if let Err(e) = poll_attached_replicator(&self.background, cx) {
            return Poll::Ready(Err(e));
        }

        let rx = self
            .waiting
            .as_mut()
            .expect("poll_background_and_wait is only called while subscribed");
        loop {
            match Pin::new(&mut *rx).poll_next(cx) {
                Poll::Ready(Some(Event::Have(_))) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(Some(
                    Event::DataUpgrade(_) | Event::PeerSync(_) | Event::BlockRequestReleased(_),
                )) => {
                    self.waiting = None;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(Some(
                    Event::Get(_) | Event::Upgrade(_) | Event::DownloadRequested(_),
                )) => {}
                // The sender lives in the core we hold an `Arc` of, so this can't happen.
                Poll::Ready(None) => {
                    return Poll::Ready(Err(HypercoreError::InvalidOperation {
                        context: "Hypercore event channel closed while a get was waiting"
                            .to_string(),
                    }));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// The block is not in the local bitfield. Answer `None`, or ask replication for it and
    /// wait until it arrives or `timeout` elapses.
    ///
    /// Takes the guard `poll` checked the bitfield under, so a block landing between that
    /// check and subscribing to events can't be missed.
    fn poll_missing_block(
        &mut self,
        cx: &mut Context<'_>,
        inner: std::sync::MutexGuard<'_, HypercoreInnerInner>,
    ) -> Poll<Result<Option<Box<[u8]>>, HypercoreError>> {
        if self.when_missing == WhenMissing::ReturnNone {
            return Poll::Ready(Ok(None));
        }
        if self.waiting.is_none() {
            // Subscribe before emitting Get so we can't miss the Have reply: a channel
            // driven by another task can answer at once. For an index past our length the
            // replicators ask for an upgrade on their own; each `DataUpgrade` lands us back
            // here to re-emit Get once the block is inside the tree.
            self.waiting = Some(inner.event_subscribe());
            inner.events.send_on_get(self.index);
            if self.timeout_sleep.is_none() {
                self.timeout_sleep = self
                    .timeout
                    .map(|timeout| Box::pin(tokio::time::sleep(timeout)));
            }
        }
        drop(inner);

        if let Some(sleep) = self.timeout_sleep.as_mut()
            && sleep.as_mut().poll(cx).is_ready()
        {
            let claim = describe_block_request_claim(&self.block_requests_in_flight, self.index);
            tracing::warn!(
                index = self.index,
                "get timed out waiting for the block: {claim}"
            );
            return Poll::Ready(Err(HypercoreError::Timeout {
                context: format!(
                    "Hypercore::get timed out waiting for block {}: {claim}",
                    self.index
                ),
            }));
        }

        match self.poll_background_and_wait(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Pending,
        }
    }
}

impl Future for GetFuture {
    type Output = Result<Option<Box<[u8]>>, HypercoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        // TODO: we really need to generalize the Either response stack
        loop {
            // Phase 2: storage read for block data (highest priority when active).
            if let Some(fut) = this.block_read_fut.as_mut() {
                let Poll::Ready(read) = fut.as_mut().poll(cx) else {
                    return Poll::Pending;
                };
                this.block_read_fut = None;
                let inner_arc = this.inner.clone();
                let inner = inner_arc.lock().unwrap();
                if !inner.bitfield.get(this.index) {
                    // Cleared since the read began, so it may have read what `clear` left behind.
                    return this.poll_missing_block(cx, inner);
                }
                match read {
                    Err(e) => return Poll::Ready(Err(e)),
                    Ok(info) => {
                        let byte_range = this.byte_range.as_ref().unwrap();
                        return match inner.block_store.read(byte_range, Some(info)) {
                            Either::Right(data) => Poll::Ready(Ok(Some(data))),
                            Either::Left(_) => Poll::Ready(Err(HypercoreError::InvalidOperation {
                                context: "Could not read block storage range".to_string(),
                            })),
                        };
                    }
                }
            }

            // Phase 1: resolve the byte range.
            if let Some(fut) = this.byte_range_fut.as_mut() {
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(byte_range)) => {
                        this.byte_range_fut = None;
                        let inner = this.inner.lock().unwrap();
                        match inner.block_store.read(&byte_range, None) {
                            Either::Right(data) => return Poll::Ready(Ok(Some(data))),
                            Either::Left(instruction) => {
                                let storage = inner.storage.clone();
                                this.block_read_fut = Some(storage.read_info(instruction));
                                this.byte_range = Some(byte_range);
                                // Loop to poll block_read_fut immediately.
                            }
                        }
                    }
                }
                continue;
            }

            // Initial: check bitfield; if block is missing, wait for replication.
            let inner_arc = this.inner.clone();
            let inner = inner_arc.lock().unwrap();
            if !inner.bitfield.get(this.index) {
                return this.poll_missing_block(cx, inner);
            }
            drop(inner);
            this.byte_range_fut = Some(ByteRangeFuture {
                inner: this.inner.clone(),
                index: this.index,
                infos: Vec::new(),
                pending_read: None,
            });
            // Loop to poll byte_range_fut immediately.
        }
    }
}

pub(crate) struct MissingNodesFuture {
    inner: Arc<Mutex<HypercoreInnerInner>>,
    merkle_tree_index: u64,
    infos: Vec<StoreInfo>,
    pending_read: Option<BoxFuture<Result<Vec<StoreInfo>, HypercoreError>>>,
}

impl Future for MissingNodesFuture {
    type Output = Result<u64, HypercoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        loop {
            if let Some(fut) = this.pending_read.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(new_infos)) => {
                        this.infos.extend(new_infos);
                        this.pending_read = None;
                    }
                }
            }

            let result = {
                let inner = this.inner.lock().unwrap();
                let infos_opt = if this.infos.is_empty() {
                    None
                } else {
                    Some(this.infos.as_slice())
                };
                inner.tree.missing_nodes(this.merkle_tree_index, infos_opt)
                // Lock is dropped here.
            };

            match result {
                Err(e) => return Poll::Ready(Err(e)),
                Ok(Either::Right(value)) => return Poll::Ready(Ok(value)),
                Ok(Either::Left(instructions)) => {
                    let storage = this.inner.lock().unwrap().storage.clone();
                    this.pending_read = Some(storage.read_infos_to_vec(Vec::from(instructions)));
                }
            }
        }
    }
}

pub(crate) struct ByteRangeFuture {
    inner: Arc<Mutex<HypercoreInnerInner>>,
    index: u64,
    infos: Vec<StoreInfo>,
    pending_read: Option<BoxFuture<Result<Vec<StoreInfo>, HypercoreError>>>,
}

impl Future for ByteRangeFuture {
    type Output = Result<NodeByteRange, HypercoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        loop {
            if let Some(fut) = this.pending_read.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(new_infos)) => {
                        this.infos.extend(new_infos);
                        this.pending_read = None;
                    }
                }
            }

            let result = {
                let inner = this.inner.lock().unwrap();
                let infos_opt = if this.infos.is_empty() {
                    None
                } else {
                    Some(this.infos.as_slice())
                };
                inner.tree.byte_range(this.index, infos_opt)
                // Lock is dropped here.
            };

            match result {
                Err(e) => return Poll::Ready(Err(e)),
                Ok(Either::Right(value)) => return Poll::Ready(Ok(value)),
                Ok(Either::Left(instructions)) => {
                    let storage = this.inner.lock().unwrap().storage.clone();
                    this.pending_read = Some(storage.read_infos_to_vec(Vec::from(instructions)));
                }
            }
        }
    }
}

pub(crate) struct VerifyProofFuture {
    inner: Arc<Mutex<HypercoreInnerInner>>,
    proof: Proof,
    // None = first attempt (no read done yet), Some = read completed
    infos: Option<Vec<StoreInfo>>,
    pending_read: Option<BoxFuture<Result<Vec<StoreInfo>, HypercoreError>>>,
}

impl Future for VerifyProofFuture {
    type Output = Result<(MerkleTreeChangeset, Option<LearnedManifest>), HypercoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        loop {
            // Phase 1: if there's a pending storage read, drive it to completion.
            if let Some(fut) = this.pending_read.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(infos)) => {
                        this.infos = Some(infos);
                        this.pending_read = None;
                        // Fall through to retry verify_proof.
                    }
                }
            }

            // Phase 2: call tree.verify_proof synchronously under the lock.
            let result = {
                let inner = this.inner.lock().unwrap();
                let learned_manifest = match inner.manifest_from_proof(&this.proof) {
                    Ok(learned_manifest) => learned_manifest,
                    Err(e) => return Poll::Ready(Err(e)),
                };
                let learned_verifier = learned_manifest.as_ref().map(|learned| &learned.verifier);
                inner
                    .tree
                    .verify_proof(
                        &this.proof,
                        inner.verifier.as_ref().or(learned_verifier),
                        this.infos.as_deref(),
                    )
                    .map(|verified| match verified {
                        Either::Right(changeset) => Either::Right((changeset, learned_manifest)),
                        Either::Left(instructions) => Either::Left(instructions),
                    })
                // Lock is dropped here.
            };

            match result {
                Err(e) => return Poll::Ready(Err(e)),
                Ok(Either::Right(value)) => return Poll::Ready(Ok(value)),
                Ok(Either::Left(_)) if this.infos.is_some() => {
                    // We already read infos and still got Left — the proof can't
                    // be satisfied, which is an error.
                    return Poll::Ready(Err(HypercoreError::InvalidOperation {
                        context: "Could not verify proof from tree".to_string(),
                    }));
                }
                Ok(Either::Left(instructions)) => {
                    let storage = this.inner.lock().unwrap().storage.clone();
                    this.pending_read = Some(storage.read_infos_to_vec(Vec::from(instructions)));
                    // Loop to poll the new future immediately.
                }
            }
        }
    }
}

pub(crate) struct ValuelessProofFuture {
    inner: Arc<Mutex<HypercoreInnerInner>>,
    block: Option<RequestBlock>,
    hash: Option<RequestBlock>,
    seek: Option<RequestSeek>,
    upgrade: Option<RequestUpgrade>,
    infos: Vec<StoreInfo>,
    pending_read: Option<BoxFuture<Result<Vec<StoreInfo>, HypercoreError>>>,
}

impl ValuelessProofFuture {
    fn new(
        inner: Arc<Mutex<HypercoreInnerInner>>,
        block: Option<RequestBlock>,
        hash: Option<RequestBlock>,
        seek: Option<RequestSeek>,
        upgrade: Option<RequestUpgrade>,
        infos: Vec<StoreInfo>,
        pending_read: Option<BoxFuture<Result<Vec<StoreInfo>, HypercoreError>>>,
    ) -> Self {
        Self {
            inner,
            block,
            hash,
            seek,
            upgrade,
            infos,
            pending_read,
        }
    }
}

impl Future for ValuelessProofFuture {
    type Output = Result<ValuelessProof, HypercoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // ValuelessProofFuture is Unpin (all fields are Unpin), so this is safe.
        let this = self.get_mut();

        loop {
            // Phase 1: if there's a pending storage read, drive it to completion.
            if let Some(fut) = this.pending_read.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(new_infos)) => {
                        this.infos.extend(new_infos);
                        this.pending_read = None;
                        // Fall through to retry create_valueless_proof.
                    }
                }
            }

            // Phase 2: call tree.create_valueless_proof synchronously under the lock.
            let result = {
                let inner = this.inner.lock().unwrap();
                let infos_opt = if this.infos.is_empty() {
                    None
                } else {
                    Some(this.infos.as_slice())
                };
                inner.tree.create_valueless_proof(
                    this.block.as_ref(),
                    this.hash.as_ref(),
                    this.seek.as_ref(),
                    this.upgrade.as_ref(),
                    infos_opt,
                )
                // Lock is dropped here.
            };

            match result {
                Err(e) => return Poll::Ready(Err(e)),
                Ok(Either::Right(value)) => return Poll::Ready(Ok(value)),
                Ok(Either::Left(instructions)) => {
                    // Need more nodes from storage. Clone storage (cheap Arc clone)
                    // outside the lock so we don't hold it across the async read.
                    let storage = this.inner.lock().unwrap().storage.clone();
                    this.pending_read = Some(storage.read_infos_to_vec(Vec::from(instructions)));
                    // Loop to poll the new future immediately.
                }
            }
        }
    }
}

pub(crate) struct VerifyAndApplyProofFuture {
    inner: Arc<Mutex<HypercoreInnerInner>>,
    proof: Proof,
    // Carried between phases
    changeset: Option<MerkleTreeChangeset>,
    bitfield_update: Option<BitfieldUpdate>,
    pending_header: Option<Header>,
    // Phase 1: verify the proof
    verify_fut: Option<VerifyProofFuture>,
    // Phase 1b: take `apply_lock`, then check the verified changeset still applies
    apply_lock_fut: Option<futures::lock::OwnedMutexLockFuture<()>>,
    /// Held until this future completes or is dropped.
    _apply_guard: Option<futures::lock::OwnedMutexGuard<()>>,
    /// The core's manifest, if it was not known before this proof
    learned_manifest: Option<LearnedManifest>,
    // Phase 1c: store `learned_manifest`, before anything verified with it
    flush_manifest_fut: Option<BoxFuture<Result<(), HypercoreError>>>,
    // Phase 2: read nodes for byte_offset_in_changeset (only if proof.block is Some)
    byte_offset_infos: Vec<StoreInfo>,
    byte_offset_read_fut: Option<BoxFuture<Result<Vec<StoreInfo>, HypercoreError>>>,
    // Phase 3: flush block data to storage
    flush_block_fut: Option<BoxFuture<Result<(), HypercoreError>>>,
    // Phase 4: flush oplog
    flush_oplog_fut: Option<BoxFuture<Result<(), HypercoreError>>>,
    // Phase 5: flush bitfield+tree+oplog (conditional)
    flush_all_fut: Option<BoxFuture<Result<(), HypercoreError>>>,
}

impl VerifyAndApplyProofFuture {
    /// What is being applied, also once it has been.
    pub(crate) fn proof(&self) -> &Proof {
        &self.proof
    }

    // Run oplog.append_changeset synchronously under the lock and return the
    // BoxFuture that flushes the resulting infos to storage.
    fn start_flush_oplog(
        inner: &Arc<Mutex<HypercoreInnerInner>>,
        changeset: &MerkleTreeChangeset,
        pending_header: &mut Option<Header>,
        bitfield_update: &Option<BitfieldUpdate>,
    ) -> Result<BoxFuture<Result<(), HypercoreError>>, HypercoreError> {
        let (storage, infos) = {
            let mut guard = inner.lock().unwrap();
            let OplogCreateHeaderOutcome {
                header,
                infos_to_flush,
            } = {
                let HypercoreInnerInner { oplog, header, .. } = &mut *guard;
                oplog.append_changeset(changeset, bitfield_update.clone(), false, header)?
            };
            *pending_header = Some(header);
            let storage = guard.storage.clone();
            (storage, infos_to_flush)
        };
        Ok(storage.flush_infos(Vec::from(infos)))
    }

    /// Start on the first write of the verified changeset: its block's data if it has a block,
    /// otherwise its oplog entry.
    fn start_applying(&mut self) -> Result<(), HypercoreError> {
        if let Some(block) = self.proof.block.as_ref() {
            let changeset = self.changeset.as_ref().unwrap();
            let next = {
                let inner = self.inner.lock().unwrap();
                match inner
                    .tree
                    .byte_offset_in_changeset(block.index, changeset, None)
                {
                    Err(e) => return Err(e),
                    Ok(Either::Right(byte_offset)) => {
                        let info = inner.block_store.put(&block.value, byte_offset);
                        let storage = inner.storage.clone();
                        drop(inner);
                        let bu = BitfieldUpdate {
                            drop: false,
                            start: block.index,
                            length: 1,
                        };
                        Either::Right((storage.flush_info(info), bu))
                    }
                    Ok(Either::Left(instructions)) => {
                        let storage = inner.storage.clone();
                        drop(inner);
                        Either::Left(storage.read_infos_to_vec(Vec::from(instructions)))
                    }
                }
            };
            match next {
                Either::Right((flush_fut, bu)) => {
                    self.bitfield_update = Some(bu);
                    self.flush_block_fut = Some(flush_fut);
                }
                Either::Left(read_fut) => {
                    self.byte_offset_read_fut = Some(read_fut);
                }
            }
        } else {
            // No block — skip straight to oplog flush.
            self.flush_oplog_fut = Some(Self::start_flush_oplog(
                &self.inner,
                self.changeset.as_ref().unwrap(),
                &mut self.pending_header,
                &self.bitfield_update,
            )?);
        }
        Ok(())
    }

    fn emit_events(
        inner: &Arc<Mutex<HypercoreInnerInner>>,
        proof: &Proof,
        bitfield_update: &Option<BitfieldUpdate>,
    ) {
        let inner = inner.lock().unwrap();
        if proof.upgrade.is_some() {
            let _ = inner
                .events
                .send(crate::replication::events::DataUpgrade {});
        }
        if let Some(bu) = bitfield_update {
            let _ = inner
                .events
                .send(crate::replication::events::Have::from(bu));
        }
        let _ = (inner, proof, bitfield_update);
    }
}

impl Future for VerifyAndApplyProofFuture {
    type Output = Result<bool, HypercoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        loop {
            // Phase 5: flush bitfield+tree+oplog.
            if let Some(fut) = this.flush_all_fut.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        this.flush_all_fut = None;
                        Self::emit_events(&this.inner, &this.proof, &this.bitfield_update);
                        return Poll::Ready(Ok(true));
                    }
                }
            }

            // Phase 4: flush oplog.
            if let Some(fut) = this.flush_oplog_fut.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        this.flush_oplog_fut = None;
                        let maybe_flush = {
                            let mut inner = this.inner.lock().unwrap();
                            inner.header = this.pending_header.take().unwrap();
                            if let Some(ref bu) = this.bitfield_update {
                                inner.bitfield.update(bu);
                                let HypercoreInnerInner {
                                    bitfield, header, ..
                                } = &mut *inner;
                                update_contiguous_length(header, bitfield, bu);
                            }
                            let changeset = this.changeset.take().unwrap();
                            if let Err(e) = inner.tree.commit(changeset) {
                                return Poll::Ready(Err(e));
                            }
                            if inner.should_flush_bitfield_and_tree_and_oplog() {
                                Some(inner.flush_bitfield_and_tree_and_oplog(false))
                            } else {
                                None
                            }
                        };
                        if let Some(fut) = maybe_flush {
                            this.flush_all_fut = Some(fut);
                            continue;
                        }
                        Self::emit_events(&this.inner, &this.proof, &this.bitfield_update);
                        return Poll::Ready(Ok(true));
                    }
                }
            }

            // Phase 3: flush block data.
            if let Some(fut) = this.flush_block_fut.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        this.flush_block_fut = None;
                        match Self::start_flush_oplog(
                            &this.inner,
                            this.changeset.as_ref().unwrap(),
                            &mut this.pending_header,
                            &this.bitfield_update,
                        ) {
                            Err(e) => return Poll::Ready(Err(e)),
                            Ok(fut) => this.flush_oplog_fut = Some(fut),
                        }
                        continue;
                    }
                }
            }

            // Phase 2: read nodes for byte_offset_in_changeset.
            if let Some(fut) = this.byte_offset_read_fut.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(infos)) => {
                        this.byte_offset_infos.extend(infos);
                        this.byte_offset_read_fut = None;
                        let block = this.proof.block.as_ref().unwrap();
                        let changeset = this.changeset.as_ref().unwrap();
                        let flush_fut = {
                            let inner = this.inner.lock().unwrap();
                            let byte_offset = match inner.tree.byte_offset_in_changeset(
                                block.index,
                                changeset,
                                Some(&this.byte_offset_infos),
                            ) {
                                Err(e) => return Poll::Ready(Err(e)),
                                Ok(Either::Right(v)) => v,
                                Ok(Either::Left(_)) => {
                                    return Poll::Ready(Err(HypercoreError::InvalidOperation {
                                        context: format!(
                                            "Could not read offset for index {} from tree",
                                            block.index
                                        ),
                                    }));
                                }
                            };
                            let info = inner.block_store.put(&block.value, byte_offset);
                            let storage = inner.storage.clone();
                            drop(inner);
                            storage.flush_info(info)
                        };
                        this.bitfield_update = Some(BitfieldUpdate {
                            drop: false,
                            start: block.index,
                            length: 1,
                        });
                        this.flush_block_fut = Some(flush_fut);
                        continue;
                    }
                }
            }

            // Phase 1c: store the manifest learned from this proof.
            if let Some(fut) = this.flush_manifest_fut.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        this.flush_manifest_fut = None;
                        if let Err(e) = this.start_applying() {
                            return Poll::Ready(Err(e));
                        }
                        continue;
                    }
                }
            }

            // Phase 1b: take the apply lock, then check the verified changeset still applies.
            // Another proof may have been applied before or since this one was verified (the same
            // upgrade from a second peer, typically). Then this one has nothing to add or no
            // longer applies, which is not an error: resolve `false` before writing anything.
            if let Some(fut) = this.apply_lock_fut.as_mut() {
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(guard) => {
                        this.apply_lock_fut = None;
                        this._apply_guard = Some(guard);
                        let changeset = this.changeset.as_ref().unwrap();
                        let adds_nothing = changeset.is_empty()
                            && this.proof.block.is_none()
                            && this.learned_manifest.is_none();
                        if adds_nothing || !this.inner.lock().unwrap().tree.commitable(changeset) {
                            return Poll::Ready(Ok(false));
                        }

                        if let Some(learned_manifest) = this.learned_manifest.take() {
                            let flush_fut =
                                this.inner.lock().unwrap().set_manifest(learned_manifest);
                            this.flush_manifest_fut = Some(flush_fut);
                        } else if let Err(e) = this.start_applying() {
                            return Poll::Ready(Err(e));
                        }
                        continue;
                    }
                }
            }

            // Phase 1: verify the proof.
            if let Some(fut) = this.verify_fut.as_mut() {
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok((changeset, learned_manifest))) => {
                        this.verify_fut = None;
                        this.learned_manifest = learned_manifest;
                        this.changeset = Some(changeset);
                        let apply_lock = this.inner.lock().unwrap().apply_lock.clone();
                        this.apply_lock_fut = Some(apply_lock.lock_owned());
                        continue;
                    }
                }
            }

            // Initial: check fork, then start verify.
            {
                let inner = this.inner.lock().unwrap();
                if this.proof.fork != inner.tree.fork {
                    return Poll::Ready(Ok(false));
                }
            }
            this.verify_fut = Some(VerifyProofFuture {
                inner: this.inner.clone(),
                proof: this.proof.clone(),
                infos: None,
                pending_read: None,
            });
        }
    }
}

pub(crate) fn update_contiguous_length(
    header: &mut Header,
    bitfield: &Bitfield,
    bitfield_update: &BitfieldUpdate,
) {
    let end = bitfield_update.start + bitfield_update.length;
    let mut c = header.hints.contiguous_length;
    if bitfield_update.drop {
        c = c.min(bitfield_update.start);
    } else if c <= end && c >= bitfield_update.start {
        c = bitfield.first_unset_at_or_after(end);
    }

    if c != header.hints.contiguous_length {
        header.hints.contiguous_length = c;
    }
}
