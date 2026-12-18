use compact_encoding::{
    CompactEncoding, EncodingError, decode_usize, map_decode, map_encode, sum_encoded_size,
    take_array, write_array,
};
use ed25519_dalek::{PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH, SigningKey};

use crate::{PartialKeypair, VerifyingKey, crypto::Manifest};

// Which optional fields a header has.
const FLAG_MANIFEST: u8 = 2;
const FLAG_KEY_PAIR: u8 = 4;

/// Oplog header.
#[derive(Debug, Clone)]
pub(crate) struct Header {
    // TODO: v11 has external
    // pub(crate) external: Option<bool>,
    /// The manifest's hash, or for a compat core its signer's public key.
    pub(crate) key: [u8; 32],
    /// Missing until learned from a peer if the core was made from just its key. Never changes
    /// once set.
    pub(crate) manifest: Option<Manifest>,
    /// Missing if the core was made from just its key.
    pub(crate) key_pair: Option<PartialKeypair>,
    // TODO: This is a keyValueArray in JS
    pub(crate) user_data: Vec<String>,
    pub(crate) tree: HeaderTree,
    pub(crate) hints: HeaderHints,
}

impl Header {
    /// The header of a new compat core, identified by the key pair's public key.
    pub(crate) fn compat(key_pair: PartialKeypair) -> Self {
        let key = key_pair.public.to_bytes();
        Self::new(key, Some(Manifest::compat_signer(key)), Some(key_pair))
    }

    /// The header of a new core identified by the hash of `manifest`.
    pub(crate) fn with_manifest(
        manifest: Manifest,
        key_pair: Option<PartialKeypair>,
    ) -> Result<Self, EncodingError> {
        Ok(Self::new(manifest.hash()?, Some(manifest), key_pair))
    }

    /// The header of a new read-only replica of the core with this `key`, about which nothing else
    /// is known yet.
    pub(crate) fn from_key(key: [u8; 32]) -> Self {
        Self::new(key, None, None)
    }

    fn new(key: [u8; 32], manifest: Option<Manifest>, key_pair: Option<PartialKeypair>) -> Self {
        Self {
            key,
            manifest,
            key_pair,
            user_data: vec![],
            tree: HeaderTree::new(),
            hints: HeaderHints {
                reorgs: vec![],
                contiguous_length: 0,
            },
        }
    }
}

/// Oplog header tree
#[derive(Debug, PartialEq, Clone)]
pub(crate) struct HeaderTree {
    pub(crate) fork: u64,
    pub(crate) length: u64,
    pub(crate) root_hash: Box<[u8]>,
    pub(crate) signature: Box<[u8]>,
}

impl HeaderTree {
    pub(crate) fn new() -> Self {
        Self {
            fork: 0,
            length: 0,
            root_hash: Box::new([]),
            signature: Box::new([]),
        }
    }
}

impl CompactEncoding for HeaderTree {
    fn encoded_size(&self) -> Result<usize, EncodingError> {
        Ok(sum_encoded_size!(
            self.fork,
            self.length,
            self.root_hash,
            self.signature
        ))
    }

    fn encode<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a mut [u8], EncodingError> {
        Ok(map_encode!(
            buffer,
            self.fork,
            self.length,
            self.root_hash,
            self.signature
        ))
    }

    fn decode(buffer: &[u8]) -> Result<(Self, &[u8]), EncodingError>
    where
        Self: Sized,
    {
        let ((fork, length, root_hash, signature), rest) =
            map_decode!(buffer, [u64, u64, Box<[u8]>, Box<[u8]>]);
        Ok((
            Self {
                fork,
                length,
                root_hash,
                signature,
            },
            rest,
        ))
    }
}

/// NB: In Javascript's sodium the secret key contains in itself also the public key, so to
/// maintain binary compatibility, we store the public key in the oplog now twice.
impl CompactEncoding for PartialKeypair {
    fn encoded_size(&self) -> Result<usize, EncodingError> {
        Ok(1 // len of public key 
            + PUBLIC_KEY_LENGTH // public key bytes
            + match self.secret {
            // Secret key contains the public key
            Some(_) => 1 + SECRET_KEY_LENGTH + PUBLIC_KEY_LENGTH,
            None => 1,
        })
    }

    fn encode<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a mut [u8], EncodingError> {
        let public_key = self.public.as_bytes().to_vec();
        let rest = public_key.encode(buffer)?;
        match &self.secret {
            Some(sk) => {
                let sk_bytes = [&sk.to_bytes()[..], &public_key[..]].concat();
                sk_bytes.encode(rest)
            }
            None => write_array(&[0], rest),
        }
    }

    fn decode(buffer: &[u8]) -> Result<(Self, &[u8]), EncodingError>
    where
        Self: Sized,
    {
        // the ful secret/private key contains the public key duplicated in it
        const FULL_SIGNING_KEY_LENGTH: usize = SECRET_KEY_LENGTH + PUBLIC_KEY_LENGTH;
        let (pk_len, rest) = decode_usize(buffer)?;
        let (public, rest) = match pk_len {
            PUBLIC_KEY_LENGTH => {
                let (pk_bytes, rest) = take_array::<PUBLIC_KEY_LENGTH>(rest)?;
                let public = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| {
                    EncodingError::invalid_data(&format!(
                        "Could not decode public key. error: [{e}]"
                    ))
                })?;
                (public, rest)
            }
            len => {
                return Err(EncodingError::invalid_data(&format!(
                    "Incorrect public key length while decoding. length = [{len}] expected [{PUBLIC_KEY_LENGTH}]"
                )));
            }
        };
        let (sk_len, rest) = decode_usize(rest)?;
        let (secret, rest) = match sk_len {
            0 => (None, rest),
            // full signing key = secret_key.cocat(public_key)
            FULL_SIGNING_KEY_LENGTH => {
                let (full_key_bytes, rest) = take_array::<FULL_SIGNING_KEY_LENGTH>(rest)?;
                let (sk_bytes, _pk_bytes) = take_array::<SECRET_KEY_LENGTH>(&full_key_bytes)?;
                (Some(SigningKey::from_bytes(&sk_bytes)), rest)
            }
            len => {
                return Err(EncodingError::invalid_data(&format!(
                    "Incorrect secret key length while decoding. length = [{len}] expected [{FULL_SIGNING_KEY_LENGTH}]"
                )));
            }
        };
        Ok((PartialKeypair { public, secret }, rest))
    }
}

/// Oplog header hints
#[derive(Debug, Clone)]
pub(crate) struct HeaderHints {
    pub(crate) reorgs: Vec<String>,
    pub(crate) contiguous_length: u64,
}

impl CompactEncoding for HeaderHints {
    fn encoded_size(&self) -> Result<usize, EncodingError> {
        Ok(sum_encoded_size!(self.reorgs, self.contiguous_length))
    }

    fn encode<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a mut [u8], EncodingError> {
        Ok(map_encode!(buffer, self.reorgs, self.contiguous_length))
    }

    fn decode(buffer: &[u8]) -> Result<(Self, &[u8]), EncodingError>
    where
        Self: Sized,
    {
        let ((reorgs, contiguous_length), rest) = map_decode!(buffer, [Vec<String>, u64]);
        Ok((
            Self {
                reorgs,
                contiguous_length,
            },
            rest,
        ))
    }
}

impl CompactEncoding for Header {
    fn encoded_size(&self) -> Result<usize, EncodingError> {
        let mut size = 1 + 1 + 32 + sum_encoded_size!(self.user_data, self.tree, self.hints);
        if let Some(manifest) = &self.manifest {
            size += manifest.encoded_size()?;
        }
        if let Some(key_pair) = &self.key_pair {
            size += key_pair.encoded_size()?;
        }
        Ok(size)
    }

    fn encode<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a mut [u8], EncodingError> {
        let mut flags = 0;
        if self.manifest.is_some() {
            flags |= FLAG_MANIFEST;
        }
        if self.key_pair.is_some() {
            flags |= FLAG_KEY_PAIR;
        }
        let rest = write_array(&[1, flags], buffer)?;
        let mut rest = self.key.encode(rest)?;
        if let Some(manifest) = &self.manifest {
            rest = manifest.encode(rest)?;
        }
        if let Some(key_pair) = &self.key_pair {
            rest = key_pair.encode(rest)?;
        }
        Ok(map_encode!(rest, self.user_data, self.tree, self.hints))
    }

    fn decode(buffer: &[u8]) -> Result<(Self, &[u8]), EncodingError>
    where
        Self: Sized,
    {
        let ([_version, flags], rest) = take_array::<2>(buffer)?;
        let (key, mut rest) = take_array::<32>(rest)?;
        let mut manifest = None;
        if flags & FLAG_MANIFEST != 0 {
            let (decoded, remaining) = Manifest::decode(rest)?;
            manifest = Some(decoded);
            rest = remaining;
        }
        let mut key_pair = None;
        if flags & FLAG_KEY_PAIR != 0 {
            let (decoded, remaining) = PartialKeypair::decode(rest)?;
            key_pair = Some(decoded);
            rest = remaining;
        }
        let ((user_data, tree, hints), rest) =
            map_decode!(rest, [Vec<String>, HeaderTree, HeaderHints]);
        Ok((
            Header {
                key,
                manifest,
                key_pair,
                user_data,
                tree,
                hints,
            },
            rest,
        ))
    }
}

#[cfg(test)]
mod tests {
    use compact_encoding::{map_decode, to_encoded_bytes};

    use super::*;

    use crate::crypto::generate_signing_key;

    #[test]
    fn encode_partial_key_pair() -> Result<(), EncodingError> {
        let signing_key = generate_signing_key();
        let key_pair = PartialKeypair {
            public: signing_key.verifying_key(),
            secret: Some(signing_key),
        };

        // sizeof(pk.len()) + sizeof(pk) + sizeof(sk.len() + sizeof(sk)
        let expected_len = 1 + 32 + 1 + 64;
        let encoded = to_encoded_bytes!(&key_pair);
        assert_eq!(encoded.len(), expected_len);
        let ((dec_kp,), rest) = map_decode!(&encoded, [PartialKeypair]);
        assert!(rest.is_empty());
        assert_eq!(key_pair.public, dec_kp.public);
        assert_eq!(
            key_pair.secret.unwrap().to_bytes(),
            dec_kp.secret.unwrap().to_bytes()
        );
        Ok(())
    }

    #[test]
    fn encode_tree() -> Result<(), EncodingError> {
        let tree = HeaderTree::new();
        let encoded = to_encoded_bytes!(tree);
        // all sizeof(0) + sizeof(0) + sizeof(vec![]) + sizeof(vec![]) == 4
        assert_eq!(encoded.len(), 4);
        let ((dec_tree,), rest) = map_decode!(&encoded, [HeaderTree]);
        assert!(rest.is_empty());
        assert_eq!(dec_tree, tree);
        Ok(())
    }

    #[test]
    fn encode_tree_with_data() -> Result<(), EncodingError> {
        let tree = HeaderTree {
            fork: 520,
            length: 647,
            root_hash: vec![12; 464].into_boxed_slice(),
            signature: vec![46; 22].into_boxed_slice(),
        };
        let encoded = to_encoded_bytes!(&tree);
        let ((dec_tree,), rest) = map_decode!(&encoded, [HeaderTree]);
        assert!(rest.is_empty());
        assert_eq!(dec_tree, tree);
        Ok(())
    }

    #[test]
    fn encode_header() -> Result<(), EncodingError> {
        //let mut enc_state = State::new();
        let signing_key = generate_signing_key();
        let signing_key = PartialKeypair {
            public: signing_key.verifying_key(),
            secret: Some(signing_key),
        };
        let header = Header::compat(signing_key);
        let encoded = to_encoded_bytes!(&header);
        let ((dec_header,), rest) = map_decode!(&encoded, [Header]);
        assert!(rest.is_empty());
        assert_eq!(
            header.key_pair.unwrap().public,
            dec_header.key_pair.unwrap().public
        );
        assert_eq!(header.tree.fork, dec_header.tree.fork);
        assert_eq!(header.tree.length, dec_header.tree.length);
        assert_eq!(header.tree.length, dec_header.tree.length);
        assert_eq!(header.manifest, dec_header.manifest);
        Ok(())
    }

    #[test]
    fn encode_header_with_only_a_key() -> Result<(), EncodingError> {
        let encoded = to_encoded_bytes!(&Header::from_key([7; 32]));
        let ((decoded,), rest) = map_decode!(&encoded, [Header]);
        assert!(rest.is_empty());
        assert_eq!(decoded.key, [7; 32]);
        assert!(decoded.manifest.is_none());
        assert!(decoded.key_pair.is_none());
        Ok(())
    }
}
