//! Where hypercores are stored: one RocksDB database in the layout of JS `hypercore-storage`.

use std::{
    fmt::{self, Debug},
    path::Path,
};

use bytes::Bytes;
use compact_encoding::{CompactEncoding, as_array};
use compact_encoding_rs::{Codec, Reader};
use ed25519_dalek::{SECRET_KEY_LENGTH, SigningKey, VerifyingKey};
use hypercore_schema::{Manifest, Node};
use hypercore_storage::{CoreHead, CoreStorage, CreateCore, KeyPair, Store, StoreOptions};

use crate::{HypercoreError, PartialKeypair, tree::MerkleTreeChangeset};

/// Where a hypercore is stored: a database that JS hypercore 11 can open too.
#[derive(Clone)]
pub struct Storage {
    store: Store,
}

impl Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage").finish_non_exhaustive()
    }
}

impl Storage {
    /// New storage backed by memory.
    pub async fn new_memory() -> Result<Self, HypercoreError> {
        let options = StoreOptions {
            wal: false,
            memory: true,
        };
        Ok(Self {
            store: Store::open_with_options(Path::new(""), options)?,
        })
    }

    /// New storage backed by the database in `dir`, which is created if missing. With `overwrite`,
    /// everything in the database is deleted first.
    ///
    /// # Errors
    ///
    /// [`HypercoreError::BadArgument`] if `dir` holds a core in the hypercore 10 format, which
    /// can no longer be read. Its files are left alone, as they may hold the only copy of its
    /// secret key.
    #[cfg(not(target_arch = "wasm32"))]
    #[tracing::instrument(err, skip_all)]
    pub async fn new_disk(dir: &Path, overwrite: bool) -> Result<Self, HypercoreError> {
        if dir.join("oplog").exists() {
            return Err(HypercoreError::BadArgument {
                context: format!("{} holds a core in the hypercore 10 format", dir.display()),
            });
        }
        let store = Store::open(dir)?;
        if overwrite {
            store.clear()?;
        }
        Ok(Self { store })
    }

    /// The core stored here, if any.
    pub(crate) fn open_core(&self) -> Result<Option<CoreStorage>, HypercoreError> {
        let Some(discovery_key) = self.store.head()?.default_discovery_key else {
            return Ok(None);
        };
        Ok(self.store.resume_core(&discovery_key)?)
    }

    /// Stores a new core, durably, as its secret key may exist nowhere else.
    pub(crate) fn create_core(
        &self,
        identity: &CoreIdentity,
    ) -> Result<CoreStorage, HypercoreError> {
        let core = self.store.create_core(CreateCore {
            key: identity.key,
            discovery_key: hypercore_protocol::discovery_key(&identity.key),
            manifest: identity
                .manifest
                .as_ref()
                .map(manifest_to_row)
                .transpose()?,
            key_pair: identity.key_pair.as_ref().map(key_pair_to_row),
            ..CreateCore::default()
        })?;
        self.store.sync_wal()?;
        Ok(core)
    }
}

/// What identifies a core and who may sign it. Stored in its auth row.
#[derive(Debug, Clone)]
pub(crate) struct CoreIdentity {
    /// The manifest's hash, or for a compat core its signer's public key.
    pub(crate) key: [u8; 32],
    /// Missing until learned from a peer if the core was made from just its key. Never changes
    /// once set.
    pub(crate) manifest: Option<Manifest>,
    /// Missing if the core was made from just its key.
    pub(crate) key_pair: Option<PartialKeypair>,
}

impl CoreIdentity {
    pub(crate) fn read(core: &CoreStorage) -> Result<Self, HypercoreError> {
        let auth = read_auth(core)?;
        let manifest = auth.manifest.as_ref().map(manifest_from_row).transpose()?;
        let key_pair = auth.key_pair.as_ref().map(key_pair_from_row).transpose()?;
        Ok(Self {
            key: auth.key,
            manifest,
            key_pair,
        })
    }
}

/// The core's auth row. To change part of it, change this and write it back, so that what only JS
/// uses is kept.
pub(crate) fn read_auth(core: &CoreStorage) -> Result<hypercore_storage::Auth, HypercoreError> {
    core.get_auth()?
        .ok_or_else(|| HypercoreError::CorruptStorage {
            context: "The core has no auth row".to_string(),
        })
}

pub(crate) fn manifest_to_row(
    manifest: &Manifest,
) -> Result<hypercore_storage::Manifest, HypercoreError> {
    let encoded = Bytes::from(manifest.to_encoded_bytes()?.into_vec());
    Ok(
        hypercore_storage::Manifest::decode(&mut Reader::new(encoded))
            .map_err(hypercore_storage::Error::from)?,
    )
}

fn manifest_from_row(row: &hypercore_storage::Manifest) -> Result<Manifest, HypercoreError> {
    let encoded = compact_encoding_rs::encode(row);
    Ok(Manifest::decode(&encoded)?.0)
}

/// As sodium does, JS keeps the public key in the last half of the secret key.
fn key_pair_to_row(key_pair: &PartialKeypair) -> KeyPair {
    KeyPair {
        public_key: key_pair.public.to_bytes(),
        secret_key: (key_pair.secret.as_ref()).map(SigningKey::to_keypair_bytes),
    }
}

fn key_pair_from_row(row: &KeyPair) -> Result<PartialKeypair, HypercoreError> {
    let public =
        VerifyingKey::from_bytes(&row.public_key).map_err(|_| HypercoreError::CorruptStorage {
            context: "The stored public key is not valid".to_string(),
        })?;
    let secret = row.secret_key.as_ref().map(|secret_key| {
        let secret_half = secret_key
            .first_chunk::<SECRET_KEY_LENGTH>()
            .expect("a stored secret key is 64 bytes");
        SigningKey::from_bytes(secret_half)
    });
    Ok(PartialKeypair { public, secret })
}

pub(crate) fn node_to_row(node: &Node) -> Result<hypercore_storage::Node, HypercoreError> {
    Ok(hypercore_storage::Node {
        index: node.index,
        size: node.length,
        hash: *as_array::<32>(&node.hash)?,
    })
}

pub(crate) fn node_from_row(row: &hypercore_storage::Node) -> Node {
    Node::new(row.index, row.hash.to_vec(), row.size)
}

/// The head row for a core once the signed `changeset` is applied to it.
pub(crate) fn head_row(changeset: &MerkleTreeChangeset) -> Result<CoreHead, HypercoreError> {
    let signature = changeset.signature.as_deref().unwrap_or_default();
    Ok(CoreHead {
        fork: changeset.fork,
        length: changeset.length,
        root_hash: *as_array::<32>(&changeset.hash())?,
        // A core holding only its prologue has none.
        signature: (!signature.is_empty()).then(|| Bytes::copy_from_slice(signature)),
        timestamp: epoch_milliseconds(),
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn epoch_milliseconds() -> u64 {
    std::time::UNIX_EPOCH
        .elapsed()
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// `wasm32-unknown-unknown` has no clock. JS reads 0 as unknown.
#[cfg(target_arch = "wasm32")]
fn epoch_milliseconds() -> u64 {
    0
}
