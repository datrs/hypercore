//! Hypercore's main abstraction. Exposes an append-only, secure log structure.
pub(crate) mod inner;

use std::{num::NonZeroU64, ops::Range, pin::Pin};

use tracing::instrument;

#[cfg(feature = "cache")]
use crate::common::cache::CacheOptions;
use crate::{
    common::{BitfieldUpdate, HypercoreError},
    core::inner::HypercoreInnerInner,
    crypto::{Manifest, MultiSignature, PartialKeypair, Patch, SignerProof, Verifier},
    storage::Storage,
};
use compact_encoding::CompactEncoding;
use ed25519_dalek::SigningKey;
use hypercore_schema::{Proof, RequestBlock, RequestSeek, RequestUpgrade};

pub(crate) use inner::HypercoreInner;
use inner::update_contiguous_length;

#[derive(Debug)]
pub(crate) struct HypercoreOptions {
    pub(crate) key: Option<[u8; 32]>,
    pub(crate) key_pair: Option<PartialKeypair>,
    pub(crate) manifest: Option<Manifest>,
    pub(crate) open: bool,
    #[cfg(feature = "cache")]
    pub(crate) node_cache_options: Option<CacheOptions>,
}

impl HypercoreOptions {
    pub(crate) fn new() -> Self {
        Self {
            key: None,
            key_pair: None,
            manifest: None,
            open: false,
            #[cfg(feature = "cache")]
            node_cache_options: None,
        }
    }
}

macro_rules! ininner {
    ($self:expr) => {
        $self.inner.inner.lock().unwrap()
    };
}

/// Where the signature of an append comes from.
enum Signing<'a> {
    Given(&'a MultiSignature),
    With(Box<SigningKey>),
}

/// Hypercore is an append-only log structure.
///
/// This is a handle: clones share one core.
#[derive(Debug, Clone)]
pub struct Hypercore {
    pub(crate) inner: HypercoreInner,
    /// Of this handle, not of the core: for gets that do not set [`GetOptions::when_missing`].
    when_missing: WhenMissing,
}

/// Response from append, matches that of the Javascript result
#[derive(Debug, PartialEq)]
pub struct AppendOutcome {
    /// Length of the hypercore after append
    pub length: u64,
    /// Byte length of the hypercore after append
    pub byte_length: u64,
}

/// What a get does if the block is not stored locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenMissing {
    /// Ask peers for the block and wait for it, including one past the verified length (then we
    /// wait for a peer to upgrade us first). This waits even while no peer is replicating the core
    /// yet, for one to connect, exactly like Javascript.
    Wait,
    /// Resolve `Ok(None)` at once, and request nothing from peers. Javascript's `wait: false`.
    ReturnNone,
}

/// Options for [`Hypercore::get_with_options`], matching Javascript's `core.get(index, opts)`.
#[derive(Debug, Clone, Default)]
pub struct GetOptions {
    /// What to do if the block is not stored locally.
    ///
    /// `None` (the default) leaves it to the handle: [`WhenMissing::Wait`], unless it is from
    /// [`Hypercore::with_get_offline`].
    pub when_missing: Option<WhenMissing>,
    /// Give up waiting after this long and return [`HypercoreError::Timeout`].
    ///
    /// `None` (the default) waits indefinitely: waiting with no timeout for a block no peer ever
    /// supplies really does block forever, like Javascript's plain `core.get(index)`.
    pub timeout: Option<std::time::Duration>,
}

impl GetOptions {
    /// Read only what is stored locally: a missing block resolves `Ok(None)` at once.
    /// Javascript's `core.get(index, { wait: false })`.
    pub fn offline() -> Self {
        Self {
            when_missing: Some(WhenMissing::ReturnNone),
            timeout: None,
        }
    }

    /// Return [`HypercoreError::Timeout`] after waiting `timeout` for a missing block. Whether to
    /// wait at all is left to the handle, as in Javascript's `core.get(index, { timeout })`.
    pub fn with_timeout(timeout: std::time::Duration) -> Self {
        Self {
            when_missing: None,
            timeout: Some(timeout),
        }
    }
}

/// Info about the hypercore
#[derive(Debug, PartialEq)]
pub struct Info {
    /// Length of the hypercore
    pub length: u64,
    /// Byte length of the hypercore
    pub byte_length: u64,
    /// Continuous length of entries in the hypercore with data
    /// starting from index 0
    pub contiguous_length: u64,
    /// Fork index. 0 if hypercore not forked.
    pub fork: u64,
    /// True if hypercore is writeable, false if read-only
    pub writeable: bool,
}

pub struct GetFuture {
    get_block: inner::GetFuture,
}

impl std::fmt::Debug for GetFuture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GetFuture").finish_non_exhaustive()
    }
}

impl Future for GetFuture {
    type Output = Result<Option<Vec<u8>>, HypercoreError>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        Pin::new(&mut self.get_mut().get_block)
            .poll(cx)
            .map_ok(|block| block.map(<[u8]>::into_vec))
    }
}

impl Hypercore {
    /// Creates/opens new hypercore using given storage and options
    pub(crate) async fn new(
        storage: Storage,
        options: HypercoreOptions,
    ) -> Result<Hypercore, HypercoreError> {
        Ok(Hypercore {
            inner: HypercoreInner::new(storage, options).await?,
            when_missing: WhenMissing::Wait,
        })
    }

    /// Another handle to this core, whose gets, and those of its clones, read only what is stored
    /// locally unless [`GetOptions::when_missing`] says otherwise. For what reads a core without
    /// options of its own, such as a tree. Javascript's `core.session({ wait: false })`.
    ///
    /// Only gets differ. As in Javascript, [`Hypercore::download`] and [`Hypercore::update`] still
    /// ask peers.
    pub fn with_get_offline(&self) -> Hypercore {
        Hypercore {
            inner: self.inner.clone(),
            when_missing: WhenMissing::ReturnNone,
        }
    }

    /// Gets basic info about the Hypercore
    pub fn info(&self) -> Info {
        self.inner.info()
    }

    /// Appends a data slice to the hypercore.
    #[instrument(err, skip_all, fields(data_len = data.len()))]
    pub async fn append(&self, data: &[u8]) -> Result<AppendOutcome, HypercoreError> {
        self.append_batch(&[data]).await
    }

    /// Appends a given batch of data slices to the hypercore.
    #[instrument(err, skip_all, fields(batch_len = batch.as_ref().len()))]
    pub async fn append_batch<A: AsRef<[u8]>, B: AsRef<[A]>>(
        &self,
        batch: B,
    ) -> Result<AppendOutcome, HypercoreError> {
        self.append_batch_signed(batch.as_ref(), None).await
    }

    /// Appends `batch` to a core that needs the signatures of several signers, which each made
    /// theirs with [`Hypercore::sign_for`]. JS `core.append(blocks, { signature })`.
    ///
    /// This core needs no key pair. Nothing is stored unless the signature is that of a quorum for
    /// exactly this core with `batch` appended.
    #[instrument(err, skip_all, fields(batch_len = batch.as_ref().len()))]
    pub async fn append_batch_with_signature<A: AsRef<[u8]>, B: AsRef<[A]>>(
        &self,
        batch: B,
        signature: &MultiSignature,
    ) -> Result<AppendOutcome, HypercoreError> {
        self.append_batch_signed(batch.as_ref(), Some(signature))
            .await
    }

    /// Signs the first `length` blocks of this core for another core, whose manifest names several
    /// signers of which `signing_key` is one.
    ///
    /// Each signer keeps a core of its own with the same blocks, on the same fork, and signs the
    /// length that the shared core is to have. [`MultiSignature::assemble`] then combines the proofs
    /// of a quorum for [`Hypercore::append_batch_with_signature`]. Signers that are not equally far
    /// can sign different lengths, if the manifest allows it: see [`Hypercore::patch_proof`].
    ///
    /// # Warning
    ///
    /// The signature says that the signer agrees to every one of these blocks, and it can not be
    /// taken back. Never sign different blocks for the same shared core, length and fork, for
    /// example from two cores. If a quorum does, both versions of the shared core are valid and its
    /// peers can end up with different ones. This is not checked.
    ///
    /// # Errors
    ///
    /// [`HypercoreError::BadArgument`] if this core has fewer than `length` blocks or `signing_key`
    /// is not one of the signers.
    #[instrument(err, skip(self, shared_core_manifest, signing_key))]
    pub async fn sign_for(
        &self,
        shared_core_manifest: &Manifest,
        signing_key: &SigningKey,
        length: u64,
    ) -> Result<SignerProof, HypercoreError> {
        let verifier = Verifier::new(&shared_core_manifest.hash()?, shared_core_manifest)?;
        // The tree must not be truncated while its nodes are read.
        let apply_lock = ininner!(self).apply_lock.clone();
        let _applying = apply_lock.lock().await;
        let tree = self.inner.tree_truncated_to(length).await?;
        verifier.sign_as_one_of_quorum(signing_key, &tree)
    }

    /// Makes a signer's `proof` of more blocks than the shared core is to have count for that core.
    /// JS `multisig.partialSignature`.
    ///
    /// `unshared_blocks` are those that were signed but will not be in the shared core: from its new
    /// length to the length given to [`Hypercore::sign_for`]. This core must have the signed blocks,
    /// or at least their tree, but needs no key. So the signers can sign as they go, and whoever
    /// assembles a signature picks the length, at most the one that a quorum has signed.
    ///
    /// Only for a manifest with [`allow_patch`](Manifest::allow_patch). Otherwise all signers must
    /// sign the same length, and a patch is ignored.
    ///
    /// # Errors
    ///
    /// [`HypercoreError::BadArgument`] if this core does not have the `unshared_blocks`, or if they
    /// end before they start.
    #[instrument(err, skip(self, proof))]
    pub async fn patch_proof(
        &self,
        proof: SignerProof,
        unshared_blocks: Range<u64>,
    ) -> Result<SignerProof, HypercoreError> {
        let Range { start, end } = unshared_blocks;
        let length = end
            .checked_sub(start)
            .filter(|_| end <= self.info().length)
            .ok_or_else(|| HypercoreError::BadArgument {
                context: format!("The core has no blocks {start}..{end}"),
            })?;
        let Some(length) = NonZeroU64::new(length) else {
            return Ok(SignerProof {
                patch: None,
                ..proof
            });
        };
        let upgrade = RequestUpgrade {
            start,
            length: length.get(),
        };
        let nodes = (self.create_proof(None, None, None, Some(upgrade)).await?)
            .and_then(|proof| proof.upgrade)
            .ok_or_else(|| HypercoreError::InvalidOperation {
                context: format!("Could not read the tree of blocks {start}..{end}"),
            })?
            .nodes;
        Ok(SignerProof {
            patch: Some(Patch { length, nodes }),
            ..proof
        })
    }

    /// Appends `batch` with the given `signature`, or else signed with the core's own key pair.
    async fn append_batch_signed<A: AsRef<[u8]>>(
        &self,
        batch: &[A],
        signature: Option<&MultiSignature>,
    ) -> Result<AppendOutcome, HypercoreError> {
        // Another change made before this one is committed would write to the same places.
        let apply_lock = ininner!(self).apply_lock.clone();
        let _applying = apply_lock.lock().await;

        let secret_key = self.inner.key_pair().and_then(|key_pair| key_pair.secret);
        let signing = match (signature, secret_key) {
            (Some(signature), _) => Signing::Given(signature),
            (None, Some(secret_key)) => Signing::With(Box::new(secret_key)),
            (None, None) => return Err(HypercoreError::NotWritable),
        };
        let Some(verifier) = ininner!(self).verifier.clone() else {
            return Err(HypercoreError::InvalidOperation {
                context: "The core's manifest is not known yet".to_string(),
            });
        };

        if batch.is_empty() {
            return Ok(self.inner.append_outcome());
        }

        // Create a changeset for the tree
        let mut changeset = ininner!(self).tree.changeset();
        let mut batch_length: usize = 0;
        for data in batch {
            batch_length += changeset.append(data.as_ref());
        }
        match signing {
            Signing::Given(signature) => {
                changeset.verify_and_set_signature(&signature.to_encoded_bytes()?, &verifier)?;
            }
            Signing::With(secret_key) => changeset.hash_and_sign(&verifier, &secret_key)?,
        }

        // Write the received data to the block store
        let byte_length = ininner!(self).tree.byte_length;
        let info = ininner!(self)
            .block_store
            .append_batch(batch, batch_length, byte_length);
        { ininner!(self).storage.flush_info(info) }.await?;

        // Append the changeset to the Oplog
        let bitfield_update = BitfieldUpdate {
            drop: false,
            start: changeset.ancestors,
            length: changeset.batch_length,
        };
        let outcome = {
            let HypercoreInnerInner { oplog, header, .. } = &mut *ininner!(self);
            oplog.append_changeset(&changeset, Some(bitfield_update.clone()), false, header)?
        };
        {
            ininner!(self)
                .storage
                .flush_infos(Vec::from(outcome.infos_to_flush))
        }
        .await?;
        ininner!(self).header = outcome.header;

        // Write to bitfield
        ininner!(self).bitfield.update(&bitfield_update);

        // Contiguous length is known only now
        {
            let HypercoreInnerInner {
                bitfield, header, ..
            } = &mut *ininner!(self);
            update_contiguous_length(header, bitfield, &bitfield_update);
        }

        // Commit changeset to in-memory tree
        ininner!(self).tree.commit(changeset)?;

        // Now ready to flush
        if self.inner.should_flush_bitfield_and_tree_and_oplog() {
            self.inner.flush_bitfield_and_tree_and_oplog(false).await?;
        }

        use tracing::trace;

        trace!(bitfield_update = ?bitfield_update, "Hppercore.append_batch emit DataUpgrade & Have");
        let _ = ininner!(self)
            .events
            .send(crate::replication::events::DataUpgrade {});
        let _ = ininner!(self)
            .events
            .send(crate::replication::events::Have::from(&bitfield_update));

        Ok(self.inner.append_outcome())
    }

    /// Subscribe to core events relevant to replication
    pub fn event_subscribe(&self) -> async_broadcast::Receiver<crate::replication::events::Event> {
        self.inner.event_subscribe()
    }

    /// The hash of the core's merkle tree at its current length, which a [`Prologue`] names to
    /// fix a core's first blocks. JS `core.treeHash()`.
    ///
    /// [`Prologue`]: crate::Prologue
    pub fn tree_hash(&self) -> [u8; 32] {
        let tree_hash = hypercore_schema::Hash::tree(&ininner!(self).tree.roots);
        tree_hash
            .as_bytes()
            .try_into()
            .expect("a BLAKE2b-256 hash is 32 bytes")
    }

    /// Check if core has the block at the given `index` locally
    #[instrument(ret, skip(self))]
    pub fn has(&self, index: u64) -> bool {
        self.inner.has(index)
    }

    /// Read the block at `index`, waiting for it if it is not stored locally.
    ///
    /// Same as [`Hypercore::get_with_options`] with the default [`GetOptions`]: a missing
    /// block, including one past the verified length, is waited for indefinitely, even while
    /// no peer is replicating the core yet. Use [`GetOptions::offline`] or
    /// [`Hypercore::with_get_offline`] to read only local data, or [`GetOptions::with_timeout`] to
    /// bound the wait.
    pub fn get(&self, index: u64) -> GetFuture {
        self.get_with_options(index, GetOptions::default())
    }

    /// Read the block at `index` (Javascript's `core.get(index, opts)`).
    ///
    /// Resolves `Ok(Some(block))` once the block is stored locally. `Ok(None)` only happens
    /// for a get that does not [wait](WhenMissing::Wait), for a block that is not stored locally.
    /// [`HypercoreError::Timeout`] means [`GetOptions::timeout`] elapsed first.
    ///
    /// Replication must be driven by someone for a waiting get to finish: a spawned
    /// [`Replicator`](crate::replication::Replicator) or channel future, or one attached with
    /// [`Hypercore::attach_replicator`], which this future then drives while it waits.
    #[instrument]
    pub fn get_with_options(
        &self,
        index: u64,
        GetOptions {
            when_missing,
            timeout,
        }: GetOptions,
    ) -> GetFuture {
        let when_missing = when_missing.unwrap_or(self.when_missing);
        GetFuture {
            get_block: self.inner.get(index, when_missing, timeout),
        }
    }

    /// Clear data for entries between start and end (exclusive) indexes.
    ///
    /// Waits for changes already being made, including a block that a replicator is storing. So if
    /// this core is replicating, keep polling its replicator while awaiting this.
    #[instrument(err, skip(self))]
    pub async fn clear(&self, start: u64, end: u64) -> Result<(), HypercoreError> {
        if start >= end {
            // NB: This is what javascript does, so we mimic that here
            return Ok(());
        }
        // A block being stored at the same time is not in the bitfield yet, so the hole punched
        // below could include it.
        let apply_lock = ininner!(self).apply_lock.clone();
        let _applying = apply_lock.lock().await;

        // Write to oplog
        let infos_to_flush = ininner!(self).oplog.clear(start, end)?;
        {
            ininner!(self)
                .storage
                .flush_infos(Vec::from(infos_to_flush))
        }
        .await?;

        // Set bitfield
        ininner!(self).bitfield.set_range(start, end - start, false);

        // Set contiguous length
        if start < ininner!(self).header.hints.contiguous_length {
            ininner!(self).header.hints.contiguous_length = start;
        }

        // Find the biggest hole that can be punched into the data
        let start = if let Some(index) = ininner!(self).bitfield.last_set_at_or_before(start) {
            index + 1
        } else {
            0
        };
        let end = if let Some(index) = ininner!(self).bitfield.first_set_at_or_after(end) {
            index
        } else {
            ininner!(self).tree.length
        };

        if start >= end {
            return Ok(());
        }

        // The end is found from the block after the hole, as a replica may not have the tree nodes
        // of the blocks in it.
        let clear_offset = self.inner.byte_offset(start).await?;
        let clear_length = self.inner.byte_offset(end).await? - clear_offset;

        // Clear blocks
        let info_to_flush = ininner!(self).block_store.clear(clear_offset, clear_length);
        { ininner!(self).storage.flush_info(info_to_flush) }.await?;

        // Now ready to flush
        if self.inner.should_flush_bitfield_and_tree_and_oplog() {
            self.inner.flush_bitfield_and_tree_and_oplog(false).await?;
        }

        Ok(())
    }

    /// The key pair that signs this core. Its public key is the core's [`key`](Self::key) only for
    /// a compat core; otherwise the key is the hash of the core's manifest. `None` for a replica
    /// made from just its key.
    pub fn key_pair(&self) -> Option<PartialKeypair> {
        self.inner.key_pair()
    }

    /// Who may sign this core. `None` for a replica made from just its key, until a peer has
    /// supplied it. JS `core.manifest`.
    pub fn manifest(&self) -> Option<Manifest> {
        self.inner.manifest()
    }

    /// The core's key, which identifies it. JS `core.key`.
    pub fn key(&self) -> [u8; 32] {
        self.inner.key()
    }

    /// The hash of [`key`](Self::key) that peers find each other by, so the key itself is never
    /// sent. JS `core.discoveryKey`.
    pub fn discovery_key(&self) -> [u8; 32] {
        hypercore_protocol::discovery_key(&self.key())
    }

    /// Create a proof for given request
    #[instrument(err, skip_all)]
    pub async fn create_proof(
        &self,
        block: Option<RequestBlock>,
        hash: Option<RequestBlock>,
        seek: Option<RequestSeek>,
        upgrade: Option<RequestUpgrade>,
    ) -> Result<Option<Proof>, HypercoreError> {
        self.inner.create_proof(block, hash, seek, upgrade).await
    }

    /// Verify and apply proof received from peer, returns true if changed, false if not
    /// possible to apply.
    #[instrument(skip_all)]
    pub async fn verify_and_apply_proof(&self, proof: Proof) -> Result<bool, HypercoreError> {
        self.inner.verify_and_apply_proof(proof).await
    }

    /// Give a core whose manifest has a prologue the blocks it covers, from `source`, whose first
    /// blocks must hash to the prologue. Only this way, or from peers, can a core without a signer
    /// get its blocks. JS `core.copyPrologue`.
    ///
    /// # Errors
    ///
    /// [`HypercoreError::BadArgument`] if this core has no prologue or `source` is shorter than it,
    /// and [`HypercoreError::InvalidChecksum`] if `source`'s blocks do not hash to it.
    #[instrument(err, skip_all)]
    pub async fn copy_prologue(&self, source: &Hypercore) -> Result<(), HypercoreError> {
        let prologue = (ininner!(self).verifier.as_ref())
            .and_then(|verifier| verifier.prologue().cloned())
            .ok_or_else(|| HypercoreError::BadArgument {
                context: "Only a core with a prologue can copy one".to_string(),
            })?;
        if source.info().length < prologue.length {
            return Err(HypercoreError::BadArgument {
                context: format!(
                    "The source has {} blocks, fewer than the prologue's {}",
                    source.info().length,
                    prologue.length
                ),
            });
        }
        for index in 0..prologue.length {
            if self.has(index) {
                continue;
            }
            let upgrade = (self.info().length < prologue.length).then_some(RequestUpgrade {
                start: 0,
                length: prologue.length,
            });
            let block = RequestBlock {
                index,
                nodes: self.missing_nodes(index).await?,
            };
            let mut proof = (source
                .create_proof(Some(block), None, None, upgrade)
                .await?)
                .ok_or_else(|| HypercoreError::InvalidOperation {
                    context: format!("The source has no proof of block {index}"),
                })?;
            // As in JS, the copy has its own history, which its prologue proves without a
            // signature.
            proof.fork = 0;
            if let Some(upgrade) = proof.upgrade.as_mut() {
                upgrade.signature.clear();
                // These lead to the source's blocks after the prologue, which it does not prove.
                upgrade.additional_nodes.clear();
            }
            if !self.verify_and_apply_proof(proof).await? {
                return Err(HypercoreError::InvalidOperation {
                    context: format!("Could not copy block {index} of the prologue"),
                });
            }
        }
        Ok(())
    }

    /// Used to fill the nodes field of a `RequestBlock` during
    /// synchronization.
    #[instrument(err, skip(self))]
    pub async fn missing_nodes(&self, index: u64) -> Result<u64, HypercoreError> {
        self.inner
            .missing_nodes_from_merkle_tree_index(index * 2)
            .await
    }

    /// Get missing nodes using a merkle tree index. Advanced variant of missing_nodes
    /// that allow for special cases of searching directly from the merkle tree.
    #[instrument(err, skip(self))]
    pub async fn missing_nodes_from_merkle_tree_index(
        &self,
        merkle_tree_index: u64,
    ) -> Result<u64, HypercoreError> {
        self.inner
            .missing_nodes_from_merkle_tree_index(merkle_tree_index)
            .await
    }

    /// Makes the hypercore read-only by deleting the secret key. Returns true if the
    /// hypercore was changed, false if the hypercore was already read-only. This is useful
    /// in scenarios where a hypercore should be made immutable after initial values have
    /// been stored.
    #[instrument(err, skip_all)]
    pub async fn make_read_only(&self) -> Result<bool, HypercoreError> {
        // An append under way would put the secret key back with its header.
        let apply_lock = ininner!(self).apply_lock.clone();
        let _applying = apply_lock.lock().await;

        let secret_key = {
            let mut inner = ininner!(self);
            let key_pair = inner.header.key_pair.as_mut();
            key_pair.and_then(|key_pair| key_pair.secret.take())
        };
        if secret_key.is_some() {
            // Need to flush clearing traces to make sure both oplog slots are cleared
            { ininner!(self).flush_bitfield_and_tree_and_oplog(true) }.await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::{PartialKeypair, generate_signing_key};

    #[tokio::test]
    async fn core_create_proof_block_only() -> Result<(), HypercoreError> {
        let hypercore = create_hypercore_with_data(10).await?;

        let proof = hypercore
            .create_proof(Some(RequestBlock { index: 4, nodes: 2 }), None, None, None)
            .await?
            .unwrap();
        let block = proof.block.unwrap();
        assert_eq!(proof.upgrade, None);
        assert_eq!(proof.seek, None);
        assert_eq!(block.index, 4);
        assert_eq!(block.nodes.len(), 2);
        assert_eq!(block.nodes[0].index, 10);
        assert_eq!(block.nodes[1].index, 13);
        Ok(())
    }

    #[tokio::test]
    async fn core_create_proof_block_and_upgrade() -> Result<(), HypercoreError> {
        let hypercore = create_hypercore_with_data(10).await?;
        let proof = hypercore
            .create_proof(
                Some(RequestBlock { index: 4, nodes: 0 }),
                None,
                None,
                Some(RequestUpgrade {
                    start: 0,
                    length: 10,
                }),
            )
            .await?
            .unwrap();
        let block = proof.block.unwrap();
        let upgrade = proof.upgrade.unwrap();
        assert_eq!(proof.seek, None);
        assert_eq!(block.index, 4);
        assert_eq!(block.nodes.len(), 3);
        assert_eq!(block.nodes[0].index, 10);
        assert_eq!(block.nodes[1].index, 13);
        assert_eq!(block.nodes[2].index, 3);
        assert_eq!(upgrade.start, 0);
        assert_eq!(upgrade.length, 10);
        assert_eq!(upgrade.nodes.len(), 1);
        assert_eq!(upgrade.nodes[0].index, 17);
        assert_eq!(upgrade.additional_nodes.len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn core_create_proof_block_and_upgrade_and_additional() -> Result<(), HypercoreError> {
        let hypercore = create_hypercore_with_data(10).await?;
        let proof = hypercore
            .create_proof(
                Some(RequestBlock { index: 4, nodes: 0 }),
                None,
                None,
                Some(RequestUpgrade {
                    start: 0,
                    length: 8,
                }),
            )
            .await?
            .unwrap();
        let block = proof.block.unwrap();
        let upgrade = proof.upgrade.unwrap();
        assert_eq!(proof.seek, None);
        assert_eq!(block.index, 4);
        assert_eq!(block.nodes.len(), 3);
        assert_eq!(block.nodes[0].index, 10);
        assert_eq!(block.nodes[1].index, 13);
        assert_eq!(block.nodes[2].index, 3);
        assert_eq!(upgrade.start, 0);
        assert_eq!(upgrade.length, 8);
        assert_eq!(upgrade.nodes.len(), 0);
        assert_eq!(upgrade.additional_nodes.len(), 1);
        assert_eq!(upgrade.additional_nodes[0].index, 17);
        Ok(())
    }

    #[tokio::test]
    async fn core_create_proof_block_and_upgrade_from_existing_state() -> Result<(), HypercoreError>
    {
        let hypercore = create_hypercore_with_data(10).await?;
        let proof = hypercore
            .create_proof(
                Some(RequestBlock { index: 1, nodes: 0 }),
                None,
                None,
                Some(RequestUpgrade {
                    start: 1,
                    length: 9,
                }),
            )
            .await?
            .unwrap();
        let block = proof.block.unwrap();
        let upgrade = proof.upgrade.unwrap();
        assert_eq!(proof.seek, None);
        assert_eq!(block.index, 1);
        assert_eq!(block.nodes.len(), 0);
        assert_eq!(upgrade.start, 1);
        assert_eq!(upgrade.length, 9);
        assert_eq!(upgrade.nodes.len(), 3);
        assert_eq!(upgrade.nodes[0].index, 5);
        assert_eq!(upgrade.nodes[1].index, 11);
        assert_eq!(upgrade.nodes[2].index, 17);
        assert_eq!(upgrade.additional_nodes.len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn core_create_proof_block_and_upgrade_from_existing_state_with_additional()
    -> Result<(), HypercoreError> {
        let hypercore = create_hypercore_with_data(10).await?;
        let proof = hypercore
            .create_proof(
                Some(RequestBlock { index: 1, nodes: 0 }),
                None,
                None,
                Some(RequestUpgrade {
                    start: 1,
                    length: 5,
                }),
            )
            .await?
            .unwrap();
        let block = proof.block.unwrap();
        let upgrade = proof.upgrade.unwrap();
        assert_eq!(proof.seek, None);
        assert_eq!(block.index, 1);
        assert_eq!(block.nodes.len(), 0);
        assert_eq!(upgrade.start, 1);
        assert_eq!(upgrade.length, 5);
        assert_eq!(upgrade.nodes.len(), 2);
        assert_eq!(upgrade.nodes[0].index, 5);
        assert_eq!(upgrade.nodes[1].index, 9);
        assert_eq!(upgrade.additional_nodes.len(), 2);
        assert_eq!(upgrade.additional_nodes[0].index, 13);
        assert_eq!(upgrade.additional_nodes[1].index, 17);
        Ok(())
    }

    #[tokio::test]
    async fn core_create_proof_block_and_seek_1_no_upgrade() -> Result<(), HypercoreError> {
        let hypercore = create_hypercore_with_data(10).await?;
        let proof = hypercore
            .create_proof(
                Some(RequestBlock { index: 4, nodes: 2 }),
                None,
                Some(RequestSeek { bytes: 8 }),
                None,
            )
            .await?
            .unwrap();
        let block = proof.block.unwrap();
        assert_eq!(proof.seek, None); // seek included in block
        assert_eq!(proof.upgrade, None);
        assert_eq!(block.index, 4);
        assert_eq!(block.nodes.len(), 2);
        assert_eq!(block.nodes[0].index, 10);
        assert_eq!(block.nodes[1].index, 13);
        Ok(())
    }

    #[tokio::test]
    async fn core_create_proof_block_and_seek_2_no_upgrade() -> Result<(), HypercoreError> {
        let hypercore = create_hypercore_with_data(10).await?;
        let proof = hypercore
            .create_proof(
                Some(RequestBlock { index: 4, nodes: 2 }),
                None,
                Some(RequestSeek { bytes: 10 }),
                None,
            )
            .await?
            .unwrap();
        let block = proof.block.unwrap();
        assert_eq!(proof.seek, None); // seek included in block
        assert_eq!(proof.upgrade, None);
        assert_eq!(block.index, 4);
        assert_eq!(block.nodes.len(), 2);
        assert_eq!(block.nodes[0].index, 10);
        assert_eq!(block.nodes[1].index, 13);
        Ok(())
    }

    #[tokio::test]
    async fn core_create_proof_block_and_seek_3_no_upgrade() -> Result<(), HypercoreError> {
        let hypercore = create_hypercore_with_data(10).await?;
        let proof = hypercore
            .create_proof(
                Some(RequestBlock { index: 4, nodes: 2 }),
                None,
                Some(RequestSeek { bytes: 13 }),
                None,
            )
            .await?
            .unwrap();
        let block = proof.block.unwrap();
        let seek = proof.seek.unwrap();
        assert_eq!(proof.upgrade, None);
        assert_eq!(block.index, 4);
        assert_eq!(block.nodes.len(), 1);
        assert_eq!(block.nodes[0].index, 10);
        assert_eq!(seek.nodes.len(), 2);
        assert_eq!(seek.nodes[0].index, 12);
        assert_eq!(seek.nodes[1].index, 14);
        Ok(())
    }

    #[tokio::test]
    async fn core_create_proof_block_and_seek_to_tree_no_upgrade() -> Result<(), HypercoreError> {
        let hypercore = create_hypercore_with_data(16).await?;
        let proof = hypercore
            .create_proof(
                Some(RequestBlock { index: 0, nodes: 4 }),
                None,
                Some(RequestSeek { bytes: 26 }),
                None,
            )
            .await?
            .unwrap();
        let block = proof.block.unwrap();
        let seek = proof.seek.unwrap();
        assert_eq!(proof.upgrade, None);
        assert_eq!(block.nodes.len(), 3);
        assert_eq!(block.nodes[0].index, 2);
        assert_eq!(block.nodes[1].index, 5);
        assert_eq!(block.nodes[2].index, 11);
        assert_eq!(seek.nodes.len(), 2);
        assert_eq!(seek.nodes[0].index, 19);
        assert_eq!(seek.nodes[1].index, 27);
        Ok(())
    }

    #[tokio::test]
    async fn core_create_proof_block_and_seek_with_upgrade() -> Result<(), HypercoreError> {
        let hypercore = create_hypercore_with_data(10).await?;
        let proof = hypercore
            .create_proof(
                Some(RequestBlock { index: 4, nodes: 2 }),
                None,
                Some(RequestSeek { bytes: 13 }),
                Some(RequestUpgrade {
                    start: 8,
                    length: 2,
                }),
            )
            .await?
            .unwrap();
        let block = proof.block.unwrap();
        let seek = proof.seek.unwrap();
        let upgrade = proof.upgrade.unwrap();
        assert_eq!(block.index, 4);
        assert_eq!(block.nodes.len(), 1);
        assert_eq!(block.nodes[0].index, 10);
        assert_eq!(seek.nodes.len(), 2);
        assert_eq!(seek.nodes[0].index, 12);
        assert_eq!(seek.nodes[1].index, 14);
        assert_eq!(upgrade.nodes.len(), 1);
        assert_eq!(upgrade.nodes[0].index, 17);
        assert_eq!(upgrade.additional_nodes.len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn core_create_proof_seek_with_upgrade() -> Result<(), HypercoreError> {
        let hypercore = create_hypercore_with_data(10).await?;
        let proof = hypercore
            .create_proof(
                None,
                None,
                Some(RequestSeek { bytes: 13 }),
                Some(RequestUpgrade {
                    start: 0,
                    length: 10,
                }),
            )
            .await?
            .unwrap();
        let seek = proof.seek.unwrap();
        let upgrade = proof.upgrade.unwrap();
        assert_eq!(proof.block, None);
        assert_eq!(seek.nodes.len(), 4);
        assert_eq!(seek.nodes[0].index, 12);
        assert_eq!(seek.nodes[1].index, 14);
        assert_eq!(seek.nodes[2].index, 9);
        assert_eq!(seek.nodes[3].index, 3);
        assert_eq!(upgrade.nodes.len(), 1);
        assert_eq!(upgrade.nodes[0].index, 17);
        assert_eq!(upgrade.additional_nodes.len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn core_verify_proof_invalid_signature() -> Result<(), HypercoreError> {
        let hypercore = create_hypercore_with_data(10).await?;
        // Invalid clone hypercore with a different public key
        let hypercore_clone = create_hypercore_with_data(0).await?;
        let proof = hypercore
            .create_proof(
                None,
                Some(RequestBlock { index: 6, nodes: 0 }),
                None,
                Some(RequestUpgrade {
                    start: 0,
                    length: 10,
                }),
            )
            .await?
            .unwrap();
        assert!(hypercore_clone.verify_and_apply_proof(proof).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn core_verify_and_apply_proof() -> Result<(), HypercoreError> {
        let main = create_hypercore_with_data(10).await?;
        let clone = create_hypercore_with_data_and_key_pair(
            0,
            PartialKeypair {
                public: main.key_pair().unwrap().public,
                secret: None,
            },
        )
        .await?;
        let index = 6;
        let nodes = clone.missing_nodes(index).await?;
        let proof = main
            .create_proof(
                None,
                Some(RequestBlock { index, nodes }),
                None,
                Some(RequestUpgrade {
                    start: 0,
                    length: 10,
                }),
            )
            .await?
            .unwrap();
        assert!(clone.verify_and_apply_proof(proof).await?);
        let main_info = main.info();
        let clone_info = clone.info();
        assert_eq!(main_info.byte_length, clone_info.byte_length);
        assert_eq!(main_info.length, clone_info.length);
        assert!(main.get(6).await?.is_some());
        assert!(
            clone
                .get_with_options(6, GetOptions::offline())
                .await?
                .is_none()
        );

        // Fetch data for index 6 and verify it is found
        let index = 6;
        let nodes = clone.missing_nodes(index).await?;
        let proof = main
            .create_proof(Some(RequestBlock { index, nodes }), None, None, None)
            .await?
            .unwrap();
        assert!(clone.verify_and_apply_proof(proof).await?);
        Ok(())
    }

    /// Two peers send one reader the same upgrade at once, as a reader connected to a writer
    /// and a seeder gets. One applies; the other no longer can and must resolve `Ok(false)`
    /// without writing anything, as JS's `_verifyExclusive` does. It used to fail with "Tree
    /// was modified during changeset" after writing its oplog entry and header, which ended
    /// replication with that peer and left the core inconsistent. Disk storage, so the applies'
    /// writes usually suspend and interleave the way they do in a live reader. When they do not,
    /// this is [`an_upgrade_the_core_already_has_changes_nothing`].
    #[tokio::test]
    async fn concurrent_upgrades_apply_once_and_the_other_is_not_an_error()
    -> Result<(), HypercoreError> {
        const LENGTH: u64 = 10;
        let writer = create_hypercore_with_data(LENGTH).await?;
        let reader_dir = tempfile::tempdir().unwrap();
        let reader_key_pair = PartialKeypair {
            public: writer.key_pair().unwrap().public,
            secret: None,
        };
        let open_reader = async |open_existing: bool| {
            let builder = crate::HypercoreBuilder::new(
                Storage::new_disk(&reader_dir.path().to_path_buf(), false).await?,
            );
            if open_existing {
                builder.open(true).build().await
            } else {
                builder.key_pair(reader_key_pair.clone()).build().await
            }
        };
        let reader = open_reader(false).await?;
        let upgrade_to_writer_length = || {
            writer.create_proof(
                None,
                None,
                None,
                Some(RequestUpgrade {
                    start: 0,
                    length: LENGTH,
                }),
            )
        };
        let from_peer_a = upgrade_to_writer_length().await?.unwrap();
        let from_peer_b = upgrade_to_writer_length().await?.unwrap();

        let (applied_a, applied_b) = futures::join!(
            reader.verify_and_apply_proof(from_peer_a),
            reader.verify_and_apply_proof(from_peer_b),
        );
        let (applied_a, applied_b) = (applied_a?, applied_b?);
        assert!(
            applied_a != applied_b,
            "exactly one upgrade applies: a {applied_a}, b {applied_b}"
        );
        assert_eq!(reader.info().length, LENGTH);

        // What was written to disk agrees with what is in memory.
        drop(reader);
        let reopened = open_reader(true).await?;
        assert_eq!(reopened.info().length, LENGTH);
        Ok(())
    }

    /// The same upgrade from a second peer, arriving once the first is applied. It used to write an
    /// empty oplog entry, announce an upgrade, and resolve `Ok(true)`.
    #[tokio::test]
    async fn an_upgrade_the_core_already_has_changes_nothing() -> Result<(), HypercoreError> {
        const LENGTH: u64 = 10;
        let writer = create_hypercore_with_data(LENGTH).await?;
        let reader = crate::HypercoreBuilder::new(Storage::new_memory().await?)
            .key(writer.key())
            .build()
            .await?;
        let whole_core = Some(RequestUpgrade {
            start: 0,
            length: LENGTH,
        });
        let upgrade = (writer.create_proof(None, None, None, whole_core).await?).unwrap();
        assert!(reader.verify_and_apply_proof(upgrade.clone()).await?);

        let oplog_bytes = || ininner!(reader).oplog.entries_byte_length;
        let oplog_bytes_before = oplog_bytes();
        let mut events = reader.inner.event_subscribe();
        assert!(!reader.verify_and_apply_proof(upgrade).await?);
        assert_eq!(oplog_bytes(), oplog_bytes_before);
        assert!(events.try_recv().is_err(), "nothing is announced");
        assert_eq!(reader.info().length, LENGTH);
        Ok(())
    }

    pub(crate) async fn create_hypercore_with_data(
        length: u64,
    ) -> Result<Hypercore, HypercoreError> {
        let signing_key = generate_signing_key();
        create_hypercore_with_data_and_key_pair(
            length,
            PartialKeypair {
                public: signing_key.verifying_key(),
                secret: Some(signing_key),
            },
        )
        .await
    }

    pub(crate) async fn create_hypercore_with_data_and_key_pair(
        length: u64,
        key_pair: PartialKeypair,
    ) -> Result<Hypercore, HypercoreError> {
        let storage = Storage::new_memory().await?;
        let hypercore = Hypercore::new(
            storage,
            HypercoreOptions {
                key: None,
                key_pair: Some(key_pair),
                manifest: None,
                open: false,
                #[cfg(feature = "cache")]
                node_cache_options: None,
            },
        )
        .await?;
        for i in 0..length {
            hypercore.append(format!("#{}", i).as_bytes()).await?;
        }
        Ok(hypercore)
    }
}
