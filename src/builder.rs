use std::fmt::Debug;
#[cfg(feature = "cache")]
use std::time::Duration;
use tracing::instrument;

#[cfg(feature = "cache")]
use crate::common::cache::CacheOptions;
use crate::{Hypercore, HypercoreError, Manifest, PartialKeypair, Storage, core::HypercoreOptions};

/// Build CacheOptions.
#[cfg(feature = "cache")]
#[derive(Debug)]
pub struct CacheOptionsBuilder(CacheOptions);

#[cfg(feature = "cache")]
impl Default for CacheOptionsBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "cache")]
impl CacheOptionsBuilder {
    /// Create a CacheOptions builder with default options
    pub fn new() -> Self {
        Self(CacheOptions::new())
    }

    /// Set cache time to live.
    pub fn time_to_live(mut self, time_to_live: Duration) -> Self {
        self.0.time_to_live = Some(time_to_live);
        self
    }

    /// Set cache time to idle.
    pub fn time_to_idle(mut self, time_to_idle: Duration) -> Self {
        self.0.time_to_idle = Some(time_to_idle);
        self
    }

    /// Set cache max capacity in bytes.
    pub fn max_capacity(mut self, max_capacity: u64) -> Self {
        self.0.max_capacity = Some(max_capacity);
        self
    }

    /// Build new cache options.
    pub(crate) fn build(self) -> CacheOptions {
        self.0
    }
}

/// Build a Hypercore instance with options.
#[derive(Debug)]
pub struct HypercoreBuilder {
    storage: Storage,
    options: HypercoreOptions,
}

impl HypercoreBuilder {
    /// Create a hypercore builder with a given storage
    pub fn new(storage: Storage) -> Self {
        Self {
            storage,
            options: HypercoreOptions::new(),
        }
    }

    /// Set key pair.
    pub fn key_pair(mut self, key_pair: PartialKeypair) -> Self {
        self.options.key_pair = Some(key_pair);
        self
    }

    /// Make a read-only replica of the core with this key, whichever kind of core it is. Whatever
    /// else is needed to verify it comes from the peers it replicates with. JS
    /// `new Hypercore(storage, key)`.
    ///
    /// Building fails if the storage already holds another core.
    pub fn key(mut self, key: [u8; 32]) -> Self {
        self.options.key = Some(key);
        self
    }

    /// Make a core whose key is the hash of `manifest`, as JS hypercore 11 and corestore 7 do,
    /// instead of a compat core, whose key is its signer's public key.
    ///
    /// The key pair must be one of the manifest's signers, and the manifest's quorum 1. Without a
    /// key pair the core is a replica of the core the manifest describes. It changes only through
    /// its peers, or through [`Hypercore::append_batch_with_signature`], which is how to append
    /// to a core with a larger quorum.
    ///
    /// [`Hypercore::append_batch_with_signature`]: crate::Hypercore::append_batch_with_signature
    ///
    /// Building fails if the storage already holds another core, if the quorum is more than the
    /// signers, or 0 without a prologue, or if the manifest needs something not supported yet:
    /// `allow_patch`, or version 0.
    ///
    /// A manifest with a [`Prologue`] and no signer makes a core that holds just the prologue's
    /// blocks, which no one can change. It takes no key pair, and gets its blocks from peers or
    /// from [`Hypercore::copy_prologue`].
    ///
    /// [`Prologue`]: crate::Prologue
    /// [`Hypercore::copy_prologue`]: crate::Hypercore::copy_prologue
    pub fn manifest(mut self, manifest: Manifest) -> Self {
        self.options.manifest = Some(manifest);
        self
    }

    /// Set open.
    pub fn open(mut self, open: bool) -> Self {
        self.options.open = open;
        self
    }

    /// Set node cache options.
    #[cfg(feature = "cache")]
    pub fn node_cache_options(mut self, builder: CacheOptionsBuilder) -> Self {
        self.options.node_cache_options = Some(builder.build());
        self
    }

    /// Build a new Hypercore.
    #[instrument(err, skip_all)]
    pub async fn build(self) -> Result<Hypercore, HypercoreError> {
        Hypercore::new(self.storage, self.options).await
    }
}
