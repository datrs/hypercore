//! Hypercore's main abstraction. Exposes an append-only, secure log structure.
pub(crate) mod inner;

use tracing::instrument;

use crate::{
    common::HypercoreError,
    crypto::{Manifest, PartialKeypair},
    storage::Storage,
};
use hypercore_schema::{Proof, RequestBlock, RequestSeek, RequestUpgrade};

pub(crate) use inner::{BackgroundFuture, HypercoreInner};

#[derive(Debug)]
pub(crate) struct HypercoreOptions {
    pub(crate) key: Option<[u8; 32]>,
    pub(crate) key_pair: Option<PartialKeypair>,
    pub(crate) manifest: Option<Manifest>,
    pub(crate) open: bool,
}

impl HypercoreOptions {
    pub(crate) fn new() -> Self {
        Self {
            key: None,
            key_pair: None,
            manifest: None,
            open: false,
        }
    }
}

macro_rules! ininner {
    ($self:expr) => {
        $self.inner.inner.lock().unwrap()
    };
}

/// Hypercore is an append-only log structure.
#[derive(Clone)]
pub struct Hypercore {
    pub(crate) inner: HypercoreInner,
    /// The replicator attached with [`Hypercore::attach_replicator`]. Not part of `inner`, which
    /// the replicator holds: the two would keep each other, and so the storage, open forever.
    pub(crate) background: BackgroundFuture,
}

impl std::fmt::Debug for Hypercore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hypercore").finish_non_exhaustive()
    }
}

/// Response from append, matches that of the Javascript result
#[derive(Debug, PartialEq)]
pub struct AppendOutcome {
    /// Length of the hypercore after append
    pub length: u64,
    /// Byte length of the hypercore after append
    pub byte_length: u64,
}

/// Options for [`Hypercore::get_with_options`], matching Javascript's `core.get(index, opts)`.
#[derive(Debug, Clone)]
pub struct GetOptions {
    /// Wait for a block that is not stored locally, including one past the verified length
    /// (then we wait for a peer to upgrade us first). This waits even while no peer is
    /// replicating the core yet, for one to connect, exactly like Javascript.
    ///
    /// When `false`, a missing block resolves `Ok(None)` at once and nothing is requested from
    /// peers.
    ///
    /// Defaults to `true`.
    pub wait: bool,
    /// Give up waiting after this long and return [`HypercoreError::Timeout`].
    ///
    /// `None` (the default) waits indefinitely: `wait: true` with no timeout on a block no
    /// peer ever supplies really does block forever, like Javascript's plain `core.get(index)`.
    pub timeout: Option<std::time::Duration>,
}

impl Default for GetOptions {
    fn default() -> Self {
        Self {
            wait: true,
            timeout: None,
        }
    }
}

impl GetOptions {
    /// Read only what is stored locally: a missing block resolves `Ok(None)` at once.
    /// Javascript's `core.get(index, { wait: false })`.
    pub fn without_waiting() -> Self {
        Self {
            wait: false,
            timeout: None,
        }
    }

    /// Wait for a missing block, but return [`HypercoreError::Timeout`] after `timeout`.
    pub fn with_timeout(timeout: std::time::Duration) -> Self {
        Self {
            wait: true,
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

impl Hypercore {
    /// Creates/opens new hypercore using given storage and options
    pub(crate) fn new(
        storage: &Storage,
        options: HypercoreOptions,
    ) -> Result<Hypercore, HypercoreError> {
        Ok(Hypercore {
            inner: HypercoreInner::new(storage, options)?,
            background: BackgroundFuture::default(),
        })
    }

    /// Gets basic info about the Hypercore
    pub fn info(&self) -> Info {
        self.inner.info()
    }

    /// Appends a data slice to the hypercore. Once this returns, it survives a power loss.
    #[instrument(err, skip_all, fields(data_len = data.len()))]
    pub async fn append(&self, data: &[u8]) -> Result<AppendOutcome, HypercoreError> {
        self.append_batch(&[data]).await
    }

    /// Appends a given batch of data slices to the hypercore: all of them, or none if it fails.
    /// Once this returns, they survive a power loss.
    #[instrument(err, skip_all, fields(batch_len = batch.as_ref().len()))]
    pub async fn append_batch<A: AsRef<[u8]>, B: AsRef<[A]>>(
        &self,
        batch: B,
    ) -> Result<AppendOutcome, HypercoreError> {
        ininner!(self).append_batch(batch.as_ref())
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
    /// no peer is replicating the core yet. Use [`GetOptions::without_waiting`] to read only
    /// local data, or [`GetOptions::with_timeout`] to bound the wait.
    #[instrument(err, skip(self))]
    pub async fn get(&self, index: u64) -> Result<Option<Vec<u8>>, HypercoreError> {
        self.get_with_options(index, GetOptions::default()).await
    }

    /// Read the block at `index` (Javascript's `core.get(index, opts)`).
    ///
    /// Resolves `Ok(Some(block))` once the block is stored locally. `Ok(None)` only happens
    /// with [`GetOptions::wait`] `= false`, for a block that is not stored locally.
    /// [`HypercoreError::Timeout`] means [`GetOptions::timeout`] elapsed first.
    ///
    /// Replication must be driven by someone for a waiting get to finish: a spawned
    /// [`Replicator`](crate::replication::Replicator) or channel future, or one attached with
    /// [`Hypercore::attach_replicator`], which this future then drives while it waits.
    #[instrument(err, skip(self))]
    pub async fn get_with_options(
        &self,
        index: u64,
        options: GetOptions,
    ) -> Result<Option<Vec<u8>>, HypercoreError> {
        self.inner
            .get(index, options, self.background.clone())
            .await
    }

    /// Clear data for entries between start and end (exclusive) indexes.
    #[instrument(err, skip(self))]
    pub async fn clear(&mut self, start: u64, end: u64) -> Result<(), HypercoreError> {
        ininner!(self).clear(start, end)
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
        self.inner.create_proof(
            block.as_ref(),
            hash.as_ref(),
            seek.as_ref(),
            upgrade.as_ref(),
        )
    }

    /// Verify and apply proof received from peer, returns true if changed, false if not
    /// possible to apply.
    #[instrument(skip_all)]
    pub async fn verify_and_apply_proof(&self, proof: Proof) -> Result<bool, HypercoreError> {
        self.inner.verify_and_apply_proof(&proof)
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
        self.inner.missing_nodes_from_merkle_tree_index(index * 2)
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
    }

    /// Makes the hypercore read-only by deleting the secret key. Returns true if the
    /// hypercore was changed, false if the hypercore was already read-only. This is useful
    /// in scenarios where a hypercore should be made immutable after initial values have
    /// been stored.
    ///
    /// Rewrites the whole database, so that the key is gone from its files too.
    #[instrument(err, skip_all)]
    pub async fn make_read_only(&mut self) -> Result<bool, HypercoreError> {
        let Some(stored_core) = ininner!(self).remove_secret_key()? else {
            return Ok(false);
        };
        // The database only appends, so the key is still in its files until they are rewritten.
        let store = stored_core.store();
        store.flush()?;
        store.compact(false)?;
        Ok(true)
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
                .get_with_options(6, GetOptions::without_waiting())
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
    /// writes suspend and interleave the way they do in a live reader.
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
            let builder =
                crate::HypercoreBuilder::new(Storage::new_disk(reader_dir.path(), false).await?);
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

    /// Asked for before another peer's upgrade took us further. It can't be applied, which must not
    /// end replication with the peer that sent it.
    #[tokio::test]
    async fn an_upgrade_to_less_than_our_length_is_not_an_error() -> Result<(), HypercoreError> {
        let writer = create_hypercore_with_data(10).await?;
        let reader = create_hypercore_with_data_and_key_pair(
            0,
            PartialKeypair {
                public: writer.key_pair().unwrap().public,
                secret: None,
            },
        )
        .await?;
        let upgrade_to = |length| {
            let upgrade = RequestUpgrade { start: 0, length };
            writer.create_proof(None, None, None, Some(upgrade))
        };
        let stale_upgrade = upgrade_to(10).await?.unwrap();
        writer.append_batch(&[b"a", b"b"]).await?;
        let upgrade = upgrade_to(12).await?.unwrap();
        assert!(reader.verify_and_apply_proof(upgrade).await?);
        assert!(!reader.verify_and_apply_proof(stale_upgrade).await?);
        assert_eq!(reader.info().length, 12);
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
            &storage,
            HypercoreOptions {
                key: None,
                key_pair: Some(key_pair),
                manifest: None,
                open: false,
            },
        )?;
        for i in 0..length {
            hypercore.append(format!("#{}", i).as_bytes()).await?;
        }
        Ok(hypercore)
    }
}
