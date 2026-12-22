use std::fmt::Debug;
use tracing::instrument;

use crate::{Hypercore, HypercoreError, Manifest, PartialKeypair, Storage, core::HypercoreOptions};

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
    /// The key pair must be the manifest's signer. Without one the core is read-only, a replica of
    /// the core the manifest describes. Building fails if the storage already holds another core,
    /// or if the manifest needs something not supported yet: only version 1 and 2 manifests with
    /// one signer, a prologue, or both, and no `allow_patch`, are.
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

    /// Build a new Hypercore.
    #[instrument(err, skip_all)]
    pub async fn build(self) -> Result<Hypercore, HypercoreError> {
        Hypercore::new(&self.storage, self.options)
    }
}
