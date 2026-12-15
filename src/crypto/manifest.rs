//! Hypercore manifests: who may sign a core. A core's key is the hash of its manifest, except for a
//! "compat" core, whose key is its one signer's public key.
//!
//! Mirrors `lib/verifier.js` and the `manifest` encoding in `lib/messages.js` of JS hypercore 11.
use blake2::{Blake2b, Digest, digest::consts::U32};
use compact_encoding::{
    CompactEncoding, EncodingError, EncodingErrorKind, VecEncodable, sum_encoded_size, take_array,
    write_array,
};

/// The signer namespace a manifest gets when none is given. `crypto.namespace('hypercore', 6)[4]`
/// in JS (`DEFAULT_NAMESPACE` in `lib/caps.js`).
pub const DEFAULT_NAMESPACE: [u8; 32] = [
    0x41, 0x44, 0xEE, 0xA5, 0x31, 0xE4, 0x83, 0xD5, 0x4E, 0x0C, 0x14, 0xF4, 0xCA, 0x68, 0xE0, 0x64,
    0x4F, 0x35, 0x53, 0x43, 0xFF, 0x6F, 0xCB, 0x0F, 0x00, 0x52, 0x00, 0xE1, 0x2C, 0xD7, 0x47, 0xCB,
];

/// Prefix of the bytes hashed by [`Manifest::hash`]. `crypto.namespace('hypercore', 6)[3]` in JS
/// (`MANIFEST` in `lib/caps.js`).
const MANIFEST: [u8; 32] = [
    0xE6, 0x4B, 0x71, 0x08, 0xEA, 0xCC, 0xE4, 0x7C, 0xFC, 0x61, 0xAC, 0x85, 0x05, 0x68, 0xF5, 0x5F,
    0x8B, 0x15, 0xB8, 0x2E, 0xC5, 0xED, 0x78, 0xC4, 0xEC, 0x59, 0x7B, 0x03, 0x6E, 0x2A, 0x14, 0x98,
];

// Version 1+ flags, `MANIFEST_*` in JS `lib/messages.js`.
const FLAG_ALLOW_PATCH: u64 = 0b0001;
const FLAG_PROLOGUE: u64 = 0b0010;
const FLAG_LINKED: u64 = 0b0100;
const FLAG_USER_DATA: u64 = 0b1000;

// Version 0 manifest types.
const V0_TYPE_PROLOGUE_ONLY: u64 = 0;
const V0_TYPE_SINGLE_SIGNER: u64 = 1;
const V0_TYPE_MULTIPLE_SIGNERS: u64 = 2;

/// The newest manifest version this crate (and JS hypercore 11) can encode.
const LATEST_MANIFEST_VERSION: u64 = 2;

/// The only hash JS supports, `'blake2b'`, is encoded as 0.
const HASH_BLAKE2B: u64 = 0;
/// The only signature JS supports, `'ed25519'`, is encoded as 0.
const SIGNATURE_ED25519: u64 = 0;

/// Who may sign a hypercore, and how many of them must. JS `createManifest`'s result.
///
/// The hash is always BLAKE2b and every signature Ed25519, the only ones JS supports, so neither
/// has a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// 0 is what JS hypercore 10 writes, 1 is JS hypercore 11's default, 2 adds `linked` and
    /// `user_data`.
    pub version: u64,
    /// Whether a quorum may sign with "patches": signatures over different, compatible lengths.
    pub allow_patch: bool,
    /// How many of `signers` must sign each length.
    pub quorum: u64,
    /// Who may sign.
    pub signers: Vec<ManifestSigner>,
    /// A fixed start of the core that needs no signature.
    pub prologue: Option<Prologue>,
    /// Keys of other cores this one is linked to. Version 2 only.
    pub linked: Option<Vec<[u8; 32]>>,
    /// Application data. Version 2 only.
    pub user_data: Option<Vec<u8>>,
}

/// One key that may sign a [`Manifest`]'s core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSigner {
    /// Separates this signer's signatures from its signatures for other uses of the same key.
    pub namespace: [u8; 32],
    /// The Ed25519 public key.
    pub public_key: [u8; 32],
}

/// The first `length` blocks of a core, fixed by their merkle tree hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prologue {
    /// The tree hash of the first `length` blocks.
    pub hash: [u8; 32],
    /// How many blocks the prologue covers.
    pub length: u64,
}

impl Manifest {
    /// The manifest JS hypercore 11 (and corestore 7) gives a core with one signer: version 1, the
    /// [`DEFAULT_NAMESPACE`], a quorum of 1. JS `Verifier.defaultSignerManifest(publicKey)`.
    pub fn default_signer(public_key: [u8; 32]) -> Self {
        Self {
            version: 1,
            ..Self::compat_signer(public_key)
        }
    }

    /// The version 0 manifest JS hypercore 10 writes for a core with one signer, whose key is
    /// that signer's public key.
    pub(crate) fn compat_signer(public_key: [u8; 32]) -> Self {
        Self {
            version: 0,
            allow_patch: false,
            quorum: 1,
            signers: vec![ManifestSigner {
                namespace: DEFAULT_NAMESPACE,
                public_key,
            }],
            prologue: None,
            linked: None,
            user_data: None,
        }
    }

    /// The manifest hash, which is the key of a core that is not "compat". JS `manifestHash` (and
    /// so `Hypercore.key(manifest)`).
    ///
    /// Fails if the manifest cannot be encoded, see [`CompactEncoding::encode`].
    pub fn hash(&self) -> Result<[u8; 32], EncodingError> {
        let encoded = self.to_encoded_bytes()?;
        let mut hasher = Blake2b::<U32>::new();
        hasher.update(MANIFEST);
        hasher.update(&encoded);
        Ok(hasher.finalize().into())
    }

    /// Whether a core with this `key` and manifest is "compat": identified by its one signer's
    /// public key rather than by the manifest's hash. JS `Verifier.isCompat`.
    pub(crate) fn is_compat(&self, key: &[u8; 32]) -> bool {
        matches!(self.signers.as_slice(), [signer] if signer.public_key == *key)
    }

    /// Errors for a manifest that its version cannot encode. JS would encode such a manifest
    /// without the fields its version lacks, so that its hash no longer covers them.
    fn check_encodable(&self) -> Result<(), EncodingError> {
        if self.version > LATEST_MANIFEST_VERSION {
            return Err(invalid(&format!(
                "Unknown manifest version: {}",
                self.version
            )));
        }
        if self.version < 2 && (self.linked.is_some() || self.user_data.is_some()) {
            return Err(invalid(&format!(
                "A version {} manifest cannot have linked or user_data",
                self.version
            )));
        }
        if self.version != 0 {
            return Ok(());
        }
        match (&self.prologue, self.version_0_type()) {
            (None, _) => Ok(()),
            (Some(prologue), V0_TYPE_PROLOGUE_ONLY)
                if prologue.length == 0 && self.quorum == 0 && !self.allow_patch =>
            {
                Ok(())
            }
            (Some(_), V0_TYPE_PROLOGUE_ONLY) => Err(invalid(
                "A version 0 prologue has length 0, quorum 0 and no allow_patch",
            )),
            (Some(_), _) => Err(invalid(
                "A version 0 manifest with signers cannot have a prologue",
            )),
        }
    }

    fn version_0_type(&self) -> u64 {
        if self.prologue.is_some() && self.signers.is_empty() {
            V0_TYPE_PROLOGUE_ONLY
        } else if self.quorum == 1 && self.signers.len() == 1 && !self.allow_patch {
            V0_TYPE_SINGLE_SIGNER
        } else {
            V0_TYPE_MULTIPLE_SIGNERS
        }
    }

    fn flags(&self) -> u64 {
        let mut flags = 0;
        if self.allow_patch {
            flags |= FLAG_ALLOW_PATCH;
        }
        if self.prologue.is_some() {
            flags |= FLAG_PROLOGUE;
        }
        if self.linked.is_some() {
            flags |= FLAG_LINKED;
        }
        if self.user_data.is_some() {
            flags |= FLAG_USER_DATA;
        }
        flags
    }

    fn version_0_encoded_size(&self) -> Result<usize, EncodingError> {
        let header = sum_encoded_size!(HASH_BLAKE2B, self.version_0_type());
        Ok(header
            + match self.version_0_type() {
                V0_TYPE_PROLOGUE_ONLY => 32,
                V0_TYPE_SINGLE_SIGNER => self.signers[0].encoded_size()?,
                _ => sum_encoded_size!(u64::from(self.allow_patch), self.quorum, self.signers),
            })
    }

    fn version_0_encode<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a mut [u8], EncodingError> {
        let manifest_type = self.version_0_type();
        let rest = HASH_BLAKE2B.encode(buffer)?;
        let rest = manifest_type.encode(rest)?;
        match manifest_type {
            V0_TYPE_PROLOGUE_ONLY => {
                let prologue = self.prologue.as_ref().expect("type 0 has a prologue");
                write_array(&prologue.hash, rest)
            }
            V0_TYPE_SINGLE_SIGNER => self.signers[0].encode(rest),
            _ => {
                let rest = u64::from(self.allow_patch).encode(rest)?;
                let rest = self.quorum.encode(rest)?;
                self.signers.encode(rest)
            }
        }
    }

    fn version_0_decode(buffer: &[u8]) -> Result<(Self, &[u8]), EncodingError> {
        let rest = decode_hash(buffer)?;
        let (manifest_type, rest) = u64::decode(rest)?;
        let empty = Self {
            version: 0,
            allow_patch: false,
            quorum: 0,
            signers: vec![],
            prologue: None,
            linked: None,
            user_data: None,
        };
        match manifest_type {
            V0_TYPE_PROLOGUE_ONLY => {
                let (hash, rest) = take_array::<32>(rest)?;
                let prologue = Some(Prologue { hash, length: 0 });
                Ok((Self { prologue, ..empty }, rest))
            }
            V0_TYPE_SINGLE_SIGNER => {
                let (signer, rest) = ManifestSigner::decode(rest)?;
                let signers = vec![signer];
                Ok((
                    Self {
                        quorum: 1,
                        signers,
                        ..empty
                    },
                    rest,
                ))
            }
            V0_TYPE_MULTIPLE_SIGNERS => {
                let (flags, rest) = u64::decode(rest)?;
                let (quorum, rest) = u64::decode(rest)?;
                let (signers, rest) = Vec::<ManifestSigner>::decode(rest)?;
                let allow_patch = flags & FLAG_ALLOW_PATCH != 0;
                Ok((
                    Self {
                        allow_patch,
                        quorum,
                        signers,
                        ..empty
                    },
                    rest,
                ))
            }
            unknown => Err(invalid(&format!("Unknown manifest type: {unknown}"))),
        }
    }
}

impl CompactEncoding for Manifest {
    fn encoded_size(&self) -> Result<usize, EncodingError> {
        self.check_encodable()?;
        if self.version == 0 {
            return Ok(self.version.encoded_size()? + self.version_0_encoded_size()?);
        }
        let mut size = sum_encoded_size!(
            self.version,
            self.flags(),
            HASH_BLAKE2B,
            self.quorum,
            self.signers
        );
        if let Some(prologue) = &self.prologue {
            size += prologue.encoded_size()?;
        }
        if let Some(linked) = &self.linked {
            size += linked.encoded_size()?;
        }
        if let Some(user_data) = &self.user_data {
            size += user_data.encoded_size()?;
        }
        Ok(size)
    }

    fn encode<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a mut [u8], EncodingError> {
        self.check_encodable()?;
        let rest = self.version.encode(buffer)?;
        if self.version == 0 {
            return self.version_0_encode(rest);
        }
        let rest = self.flags().encode(rest)?;
        let rest = HASH_BLAKE2B.encode(rest)?;
        let rest = self.quorum.encode(rest)?;
        let mut rest = self.signers.encode(rest)?;
        if let Some(prologue) = &self.prologue {
            rest = prologue.encode(rest)?;
        }
        if let Some(linked) = &self.linked {
            rest = linked.encode(rest)?;
        }
        if let Some(user_data) = &self.user_data {
            rest = user_data.encode(rest)?;
        }
        Ok(rest)
    }

    fn decode(buffer: &[u8]) -> Result<(Self, &[u8]), EncodingError> {
        let (version, rest) = u64::decode(buffer)?;
        if version == 0 {
            return Self::version_0_decode(rest);
        }
        if version > LATEST_MANIFEST_VERSION {
            return Err(invalid(&format!("Unknown manifest version: {version}")));
        }
        let (flags, rest) = u64::decode(rest)?;
        let rest = decode_hash(rest)?;
        let (quorum, rest) = u64::decode(rest)?;
        let (signers, mut rest) = Vec::<ManifestSigner>::decode(rest)?;
        let mut prologue = None;
        if flags & FLAG_PROLOGUE != 0 {
            let (decoded, remaining) = Prologue::decode(rest)?;
            prologue = Some(decoded);
            rest = remaining;
        }
        let mut linked = None;
        if flags & FLAG_LINKED != 0 {
            let (decoded, remaining) = Vec::<[u8; 32]>::decode(rest)?;
            linked = Some(decoded);
            rest = remaining;
        }
        let mut user_data = None;
        if flags & FLAG_USER_DATA != 0 {
            let (decoded, remaining) = Vec::<u8>::decode(rest)?;
            user_data = Some(decoded);
            rest = remaining;
        }
        Ok((
            Self {
                version,
                allow_patch: flags & FLAG_ALLOW_PATCH != 0,
                quorum,
                signers,
                prologue,
                linked,
                user_data,
            },
            rest,
        ))
    }
}

impl CompactEncoding for ManifestSigner {
    fn encoded_size(&self) -> Result<usize, EncodingError> {
        Ok(SIGNATURE_ED25519.encoded_size()? + 32 + 32)
    }

    fn encode<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a mut [u8], EncodingError> {
        let rest = SIGNATURE_ED25519.encode(buffer)?;
        let rest = write_array(&self.namespace, rest)?;
        write_array(&self.public_key, rest)
    }

    fn decode(buffer: &[u8]) -> Result<(Self, &[u8]), EncodingError> {
        let (signature, rest) = u64::decode(buffer)?;
        if signature != SIGNATURE_ED25519 {
            return Err(invalid(&format!("Unknown signature id: {signature}")));
        }
        let (namespace, rest) = take_array::<32>(rest)?;
        let (public_key, rest) = take_array::<32>(rest)?;
        Ok((
            Self {
                namespace,
                public_key,
            },
            rest,
        ))
    }
}

impl VecEncodable for ManifestSigner {
    fn vec_encoded_size(vec: &[Self]) -> Result<usize, EncodingError> {
        let mut size = vec.len().encoded_size()?;
        for signer in vec {
            size += signer.encoded_size()?;
        }
        Ok(size)
    }
}

impl CompactEncoding for Prologue {
    fn encoded_size(&self) -> Result<usize, EncodingError> {
        Ok(32 + self.length.encoded_size()?)
    }

    fn encode<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a mut [u8], EncodingError> {
        let rest = write_array(&self.hash, buffer)?;
        self.length.encode(rest)
    }

    fn decode(buffer: &[u8]) -> Result<(Self, &[u8]), EncodingError> {
        let (hash, rest) = take_array::<32>(buffer)?;
        let (length, rest) = u64::decode(rest)?;
        Ok((Self { hash, length }, rest))
    }
}

/// Reads the hash id, which must be BLAKE2b's.
fn decode_hash(buffer: &[u8]) -> Result<&[u8], EncodingError> {
    let (hash, rest) = u64::decode(buffer)?;
    if hash != HASH_BLAKE2B {
        return Err(invalid(&format!("Unknown hash id: {hash}")));
    }
    Ok(rest)
}

fn invalid(message: &str) -> EncodingError {
    EncodingError::new(EncodingErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(byte: u8) -> ManifestSigner {
        ManifestSigner {
            namespace: [byte; 32],
            public_key: [byte + 1; 32],
        }
    }

    fn round_trip(manifest: &Manifest) {
        let encoded = manifest.to_encoded_bytes().unwrap();
        let (decoded, rest) = Manifest::decode(&encoded).unwrap();
        assert!(rest.is_empty());
        assert_eq!(&decoded, manifest);
    }

    #[test]
    fn every_encodable_shape_round_trips() {
        let prologue = Some(Prologue {
            hash: [7; 32],
            length: 300,
        });
        let v0_prologue_only = Manifest {
            version: 0,
            quorum: 0,
            signers: vec![],
            prologue: Some(Prologue {
                hash: [7; 32],
                length: 0,
            }),
            ..Manifest::compat_signer([1; 32])
        };
        let v0_multiple = Manifest {
            allow_patch: true,
            quorum: 2,
            signers: vec![signer(1), signer(3), signer(5)],
            ..Manifest::compat_signer([1; 32])
        };
        let v1_everything = Manifest {
            version: 1,
            prologue: prologue.clone(),
            ..v0_multiple.clone()
        };
        let v2_everything = Manifest {
            version: 2,
            linked: Some(vec![[9; 32], [10; 32]]),
            user_data: Some(b"hello".to_vec()),
            ..v1_everything.clone()
        };
        for manifest in [
            Manifest::compat_signer([1; 32]),
            v0_prologue_only,
            v0_multiple,
            Manifest::default_signer([1; 32]),
            v1_everything,
            v2_everything,
        ] {
            round_trip(&manifest);
        }
    }

    #[test]
    fn compat_signer_encoding_is_what_hypercore_10_writes() {
        let encoded = Manifest::compat_signer([1; 32]).to_encoded_bytes().unwrap();
        // version 0, blake2b, type 1, ed25519, namespace, public key
        let expected = [&[0, 0, 1, 0][..], &DEFAULT_NAMESPACE, &[1; 32]].concat();
        assert_eq!(&*encoded, &expected[..]);
    }

    #[test]
    fn unencodable_manifests_are_errors() {
        let v1_with_linked = Manifest {
            linked: Some(vec![]),
            ..Manifest::default_signer([1; 32])
        };
        let v0_with_signers_and_prologue = Manifest {
            prologue: Some(Prologue {
                hash: [7; 32],
                length: 0,
            }),
            ..Manifest::compat_signer([1; 32])
        };
        let v0_prologue_with_length = Manifest {
            signers: vec![],
            quorum: 0,
            prologue: Some(Prologue {
                hash: [7; 32],
                length: 1,
            }),
            ..Manifest::compat_signer([1; 32])
        };
        let version_3 = Manifest {
            version: 3,
            ..Manifest::default_signer([1; 32])
        };
        for manifest in [
            v1_with_linked,
            v0_with_signers_and_prologue,
            v0_prologue_with_length,
            version_3,
        ] {
            assert!(manifest.to_encoded_bytes().is_err(), "{manifest:?}");
            assert!(manifest.hash().is_err(), "{manifest:?}");
        }
    }
}
