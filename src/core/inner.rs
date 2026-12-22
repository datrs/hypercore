use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
};

use bytes::Bytes;
use hypercore_storage::{CoreStorage, CoreTx, Hints};
use tracing::{instrument, trace};

use crate::{
    bitfield::{Bitfield, FixedBitfield},
    common::{BitfieldUpdate, HypercoreError},
    crypto::{Manifest, PartialKeypair, Verifier, generate_signing_key},
    storage::{CoreIdentity, Storage, head_row, manifest_to_row, node_to_row, read_auth},
    tree::{MerkleTree, MerkleTreeChangeset},
};
use hypercore_schema::{Proof, RequestBlock, RequestSeek, RequestUpgrade};

use super::{AppendOutcome, GetOptions, HypercoreOptions, Info};

/// A core's state in memory, which is always what is stored: a change is written as one batch,
/// and then applied here. Its lock is held throughout, so changes at the same time queue.
pub(crate) struct HypercoreInnerInner {
    stored_core: CoreStorage,
    pub(crate) identity: CoreIdentity,
    /// Signs and verifies by the core's key and manifest. Missing until the manifest is known.
    pub(crate) verifier: Option<Verifier>,
    pub(crate) tree: MerkleTree,
    pub(crate) bitfield: Bitfield,
    hints: Hints,
    pub(crate) events: crate::replication::events::Events,
}

/// The identity of a new core: a replica that knows nothing but its `key` if given,
/// otherwise compat unless `manifest` is given. With a `manifest` and no `key_pair` the core is
/// read-only, as is one whose manifest has no signer and so takes no key pair.
fn new_core_identity(
    key: Option<[u8; 32]>,
    key_pair: Option<PartialKeypair>,
    manifest: Option<Manifest>,
) -> Result<CoreIdentity, HypercoreError> {
    if let Some(key) = key {
        if key_pair.is_some() || manifest.is_some() {
            return Err(HypercoreError::BadArgument {
                context: "A key can not be used together with a key pair or manifest".to_string(),
            });
        }
        return Ok(CoreIdentity {
            key,
            manifest: None,
            key_pair: None,
        });
    }
    let Some(manifest) = manifest else {
        let key_pair = key_pair.unwrap_or_else(|| {
            let signing_key = generate_signing_key();
            PartialKeypair {
                public: signing_key.verifying_key(),
                secret: Some(signing_key),
            }
        });
        let key = key_pair.public.to_bytes();
        return Ok(CoreIdentity {
            key,
            manifest: Some(Manifest::default_signer(key)),
            key_pair: Some(key_pair),
        });
    };
    let key = manifest.hash()?;
    let signer = Verifier::new(&key, &manifest)?.signer();
    let key_pair = match (signer, key_pair) {
        (None, None) => None,
        (Some(signer), None) => Some(PartialKeypair {
            public: signer,
            secret: None,
        }),
        (Some(signer), Some(key_pair)) if key_pair.public == signer => Some(key_pair),
        (_, Some(_)) => {
            return Err(HypercoreError::BadArgument {
                context: "The key pair is not the manifest's signer".to_string(),
            });
        }
    };
    Ok(CoreIdentity {
        key,
        manifest: Some(manifest),
        key_pair,
    })
}

/// A manifest that a peer supplied for a core made from just its key.
#[derive(Debug)]
pub(crate) struct LearnedManifest {
    manifest: Manifest,
    verifier: Verifier,
}

impl HypercoreInnerInner {
    fn new(storage: &Storage, options: HypercoreOptions) -> Result<Self, HypercoreError> {
        let must_store_requested_core = options.key.is_some() || options.manifest.is_some();
        let new_core = if options.open {
            if must_store_requested_core || options.key_pair.is_some() {
                return Err(HypercoreError::BadArgument {
                    context: "Key, key pair or manifest can not be used when building an \
                              openable hypercore"
                        .to_string(),
                });
            }
            None
        } else {
            Some(new_core_identity(
                options.key,
                options.key_pair,
                options.manifest,
            )?)
        };

        let stored_core = match (storage.open_core()?, &new_core) {
            (Some(stored_core), _) => stored_core,
            (None, Some(new_core)) => storage.create_core(new_core)?,
            (None, None) => return Err(HypercoreError::EmptyStorage),
        };
        let identity = CoreIdentity::read(&stored_core)?;
        if must_store_requested_core && new_core.is_some_and(|new| new.key != identity.key) {
            return Err(HypercoreError::BadArgument {
                context: "Another hypercore than the requested one is stored here".to_string(),
            });
        }
        let verifier = (identity.manifest.as_ref())
            .map(|manifest| Verifier::new(&identity.key, manifest))
            .transpose()?;

        let mut pages = Vec::new();
        for (page_index, bytes) in stored_core.bitfield_pages()? {
            let page = FixedBitfield::from_bytes(&bytes).ok_or_else(|| {
                HypercoreError::CorruptStorage {
                    context: format!("Bitfield page {page_index} has {} bytes", bytes.len()),
                }
            })?;
            pages.push((page_index, page));
        }
        let bitfield = Bitfield::new(pages);

        let mut hints = stored_core.get_hints()?.unwrap_or_default();
        // As JS does, since the stored one is only a hint.
        hints.contiguous_length = first_missing_block(&bitfield, hints.contiguous_length);

        Ok(Self {
            tree: MerkleTree::open(stored_core.clone())?,
            stored_core,
            identity,
            verifier,
            bitfield,
            hints,
            events: crate::replication::events::Events::new(),
        })
    }

    pub(crate) fn info(&self) -> Info {
        Info {
            length: self.tree.length,
            byte_length: self.tree.byte_length,
            contiguous_length: self.hints.contiguous_length,
            fork: self.tree.fork,
            writeable: self
                .key_pair()
                .is_some_and(|key_pair| key_pair.secret.is_some()),
        }
    }

    pub(crate) fn key_pair(&self) -> Option<&PartialKeypair> {
        self.identity.key_pair.as_ref()
    }

    /// The core's key: the signer's public key for a compat core, the manifest hash otherwise.
    pub(crate) fn key(&self) -> [u8; 32] {
        self.identity.key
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

    fn append_outcome(&self) -> AppendOutcome {
        AppendOutcome {
            length: self.tree.length,
            byte_length: self.tree.byte_length,
        }
    }

    fn stored_block(&self, index: u64) -> Result<Option<Vec<u8>>, HypercoreError> {
        if !self.bitfield.get(index) {
            return Ok(None);
        }
        let block =
            self.stored_core
                .get_block(index)?
                .ok_or_else(|| HypercoreError::CorruptStorage {
                    context: format!("Block {index} is in the bitfield but not stored"),
                })?;
        Ok(Some(block.into()))
    }

    pub(crate) fn append_batch<A: AsRef<[u8]>>(
        &mut self,
        batch: &[A],
    ) -> Result<AppendOutcome, HypercoreError> {
        let secret_key = self
            .key_pair()
            .and_then(|key_pair| key_pair.secret.as_ref());
        let (Some(secret_key), Some(verifier)) = (secret_key, &self.verifier) else {
            return Err(HypercoreError::NotWritable);
        };
        if batch.is_empty() {
            return Ok(self.append_outcome());
        }

        let mut changeset = self.tree.changeset();
        let mut write = self.stored_core.write();
        for (index, block) in (self.tree.length..).zip(batch) {
            changeset.append(block.as_ref());
            write.put_block(index, Bytes::copy_from_slice(block.as_ref()));
        }
        changeset.hash_and_sign(verifier, secret_key)?;
        let appended = BitfieldUpdate {
            drop: false,
            start: self.tree.length,
            length: batch.len() as u64,
        };
        self.commit(write, Some(changeset), Some(&appended))?;
        // Losing a block after its length was signed, and signing another in its place, would fork
        // the core. Blocks from peers are not synced, as they can be downloaded again.
        self.stored_core.store().sync_wal()?;

        self.send_change_events(true, Some(&appended));
        Ok(self.append_outcome())
    }

    pub(crate) fn clear(&mut self, start: u64, end: u64) -> Result<(), HypercoreError> {
        let end = end.min(self.tree.length);
        if start >= end {
            // NB: This is what javascript does, so we mimic that here
            return Ok(());
        }
        let mut write = self.stored_core.write();
        write.delete_block_range(start, end);
        let cleared = BitfieldUpdate {
            drop: true,
            start,
            length: end - start,
        };
        self.commit(write, None, Some(&cleared))
    }

    /// Returns the core it was removed from, or `None` if there was no secret key. It is gone from
    /// what the database holds, but not yet from its files.
    pub(crate) fn remove_secret_key(&mut self) -> Result<Option<CoreStorage>, HypercoreError> {
        let Some(key_pair) = self.identity.key_pair.as_mut() else {
            return Ok(None);
        };
        if key_pair.secret.is_none() {
            return Ok(None);
        }
        let mut auth = read_auth(&self.stored_core)?;
        if let Some(stored_key_pair) = auth.key_pair.as_mut() {
            stored_key_pair.secret_key = None;
        }
        let mut write = self.stored_core.write();
        write.set_auth(&auth);
        self.stored_core.flush(write)?;
        key_pair.secret = None;
        Ok(Some(self.stored_core.clone()))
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
            None if proof.upgrade.is_some() => Manifest::default_signer(self.identity.key),
            None => return Ok(None),
        };
        let verifier = Verifier::new(&self.identity.key, &manifest)?;
        Ok(Some(LearnedManifest { manifest, verifier }))
    }

    /// Returns whether `proof` changed anything.
    fn verify_and_apply_proof(&mut self, proof: &Proof) -> Result<bool, HypercoreError> {
        if proof.fork != self.tree.fork {
            return Ok(false);
        }
        // Another peer's upgrade got here first, and took us further.
        if let Some(upgrade) = &proof.upgrade
            && upgrade.start + upgrade.length < self.tree.length
        {
            return Ok(false);
        }

        let learned_manifest = self.manifest_from_proof(proof)?;
        let learned_verifier = learned_manifest.as_ref().map(|learned| &learned.verifier);
        let verifier = self.verifier.as_ref().or(learned_verifier);
        let changeset = self.tree.verify_proof(proof, verifier)?;
        let upgraded = changeset.upgraded;
        if learned_manifest.is_none() && !upgraded && changeset.nodes.is_empty() {
            return Ok(false);
        }

        let mut write = self.stored_core.write();
        if let Some(learned) = &learned_manifest {
            let mut auth = read_auth(&self.stored_core)?;
            auth.manifest = Some(manifest_to_row(&learned.manifest)?);
            write.set_auth(&auth);
        }
        let received = proof.block.as_ref().map(|block| {
            write.put_block(block.index, Bytes::copy_from_slice(&block.value));
            BitfieldUpdate {
                drop: false,
                start: block.index,
                length: 1,
            }
        });
        self.commit(write, Some(changeset), received.as_ref())?;
        if let Some(learned) = learned_manifest {
            self.identity.manifest = Some(learned.manifest);
            self.verifier = Some(learned.verifier);
        }

        self.send_change_events(upgraded, received.as_ref());
        Ok(true)
    }

    /// Stores `write` along with the rows for a changeset of the current tree and an update of
    /// which blocks are stored, all or nothing, and then applies both in memory.
    fn commit(
        &mut self,
        mut write: CoreTx,
        changeset: Option<MerkleTreeChangeset>,
        bitfield_update: Option<&BitfieldUpdate>,
    ) -> Result<(), HypercoreError> {
        if let Some(changeset) = &changeset {
            for node in &changeset.nodes {
                write.put_tree_node(node_to_row(node)?);
            }
            if changeset.upgraded {
                write.set_head(&head_row(changeset)?);
            }
        }
        let mut hints = self.hints;
        let mut changed_pages = Vec::new();
        if let Some(update) = bitfield_update {
            changed_pages = self.bitfield.pages_changed_by_setting_range(
                update.start,
                update.length,
                !update.drop,
            );
            for (page_index, page) in &changed_pages {
                write.put_bitfield_page(*page_index, page.to_bytes().into());
            }
            hints.contiguous_length =
                contiguous_length_after(update, hints.contiguous_length, &self.bitfield);
        }
        if hints != self.hints {
            write.set_hints(&hints);
        }
        self.stored_core.flush(write)?;

        if let Some(changeset) = changeset {
            self.tree.commit(changeset);
        }
        self.bitfield.replace_pages(changed_pages);
        self.hints = hints;
        Ok(())
    }

    /// Best-effort, like every event. See [`crate::replication::events::Events::send`].
    fn send_change_events(&self, upgraded: bool, stored_blocks: Option<&BitfieldUpdate>) {
        use crate::replication::events::{DataUpgrade, Have};
        trace!(upgraded, ?stored_blocks, "core changed");
        if upgraded {
            let _ = self.events.send(DataUpgrade {});
        }
        if let Some(stored_blocks) = stored_blocks {
            let _ = self.events.send(Have::from(stored_blocks));
        }
    }
}

/// How many blocks from the first are stored without a gap once `update` is applied to `bitfield`.
fn contiguous_length_after(
    update: &BitfieldUpdate,
    contiguous_length: u64,
    bitfield: &Bitfield,
) -> u64 {
    let end = update.start + update.length;
    if update.drop {
        contiguous_length.min(update.start)
    } else if (update.start..=end).contains(&contiguous_length) {
        // The update changes nothing from `end` on.
        first_missing_block(bitfield, end)
    } else {
        contiguous_length
    }
}

/// The first block at or after `index` that is not stored.
fn first_missing_block(bitfield: &Bitfield, index: u64) -> u64 {
    bitfield
        .index_of(false, index)
        .expect("a bitfield always has unset bits past its last page")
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
            peers: self.peers.clone(),
            download_ranges: self.download_ranges.clone(),
            block_requests_in_flight: self.block_requests_in_flight.clone(),
        }
    }
}

impl HypercoreInner {
    pub(crate) fn new(
        storage: &Storage,
        options: HypercoreOptions,
    ) -> Result<Self, HypercoreError> {
        Ok(Self {
            inner: Arc::new(Mutex::new(HypercoreInnerInner::new(storage, options)?)),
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
        self.inner.lock().unwrap().identity.manifest.clone()
    }
    /// The manifest, if peers need it to verify this core. For a compat core its key is enough.
    pub(crate) fn manifest_needed_by_peers(&self) -> Option<Manifest> {
        let inner = self.inner.lock().unwrap();
        let manifest = inner.identity.manifest.as_ref()?;
        (!manifest.is_compat(&inner.identity.key)).then(|| manifest.clone())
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
            let Some(run_start) = inner.bitfield.index_of(true, from) else {
                break;
            };
            if run_start >= length {
                break;
            }
            let run_end = first_missing_block(&inner.bitfield, run_start).min(length);
            runs.push((run_start, run_end - run_start));
            from = run_end;
        }
        runs
    }

    /// The first block at or after `index` that is not stored locally.
    pub(crate) fn first_missing_block_at_or_after(&self, index: u64) -> u64 {
        first_missing_block(&self.inner.lock().unwrap().bitfield, index)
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

    pub(crate) fn missing_nodes_from_merkle_tree_index(
        &self,
        merkle_tree_index: u64,
    ) -> Result<u64, HypercoreError> {
        self.inner
            .lock()
            .unwrap()
            .tree
            .missing_nodes(merkle_tree_index)
    }

    /// Returns whether `proof` changed anything.
    pub(crate) fn verify_and_apply_proof(&self, proof: &Proof) -> Result<bool, HypercoreError> {
        self.inner.lock().unwrap().verify_and_apply_proof(proof)
    }

    /// Drives the replicator in `background`, if any, while it waits.
    pub(crate) fn get(
        &self,
        index: u64,
        options: GetOptions,
        background: BackgroundFuture,
    ) -> GetFuture {
        GetFuture {
            inner: self.inner.clone(),
            index,
            options,
            background,
            waiting: None,
            timeout_sleep: None,
            block_requests_in_flight: self.block_requests_in_flight.clone(),
        }
    }

    /// `None` if the requested block is not stored here.
    pub(crate) fn create_proof(
        &self,
        block: Option<&RequestBlock>,
        hash: Option<&RequestBlock>,
        seek: Option<&RequestSeek>,
        upgrade: Option<&RequestUpgrade>,
    ) -> Result<Option<Proof>, HypercoreError> {
        let inner = self.inner.lock().unwrap();
        let valueless_proof = (inner.tree).create_valueless_proof(block, hash, seek, upgrade)?;
        let Some(block) = block else {
            return Ok(Some(valueless_proof.into_proof(None)));
        };
        let value = inner.stored_block(block.index)?;
        Ok(value.map(|value| valueless_proof.into_proof(Some(value))))
    }
}

pub(crate) struct GetFuture {
    inner: Arc<Mutex<HypercoreInnerInner>>,
    index: u64,
    options: GetOptions,
    // Replication: drive the background replicator while waiting for this block.
    background: BackgroundFuture,
    waiting: Option<async_broadcast::Receiver<crate::replication::events::Event>>,
    /// Started on the first miss, from [`GetOptions::timeout`].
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

    /// The block is not in the local bitfield. Without `wait`, answer `None`; otherwise
    /// ask replication for it and wait until it arrives or [`GetOptions::timeout`] elapses.
    ///
    /// Takes the guard `poll` checked the bitfield under, so a block landing between that
    /// check and subscribing to events can't be missed.
    fn poll_missing_block(
        &mut self,
        cx: &mut Context<'_>,
        inner: std::sync::MutexGuard<'_, HypercoreInnerInner>,
    ) -> Poll<Result<Option<Vec<u8>>, HypercoreError>> {
        if !self.options.wait {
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
                    .options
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
    type Output = Result<Option<Vec<u8>>, HypercoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let inner_arc = this.inner.clone();
        let inner = inner_arc.lock().unwrap();
        match inner.stored_block(this.index) {
            Ok(None) => this.poll_missing_block(cx, inner),
            read => Poll::Ready(read),
        }
    }
}
