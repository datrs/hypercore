//! The signature of a core whose key is its manifest's hash: one proof for each signer that signed.
//! Mirrors `multiSignature` in `lib/messages.js` of JS hypercore 11.
use compact_encoding::{
    CompactEncoding, EncodingError, VecEncodable, map_decode, map_encode, sum_encoded_size,
    take_array, write_array,
};
use ed25519_dalek::SIGNATURE_LENGTH;
use hypercore_schema::Node;
use std::{collections::HashSet, num::NonZeroU64};

/// The signatures of a quorum of a core's signers, for
/// [`Hypercore::append_batch_with_signature`]. Its encoding is what JS `multisig.assemble` returns.
///
/// [`Hypercore::append_batch_with_signature`]: crate::Hypercore::append_batch_with_signature
#[derive(Debug, Clone, PartialEq)]
pub struct MultiSignature {
    pub(crate) proofs: Vec<AssembledProof>,
    /// The nodes of all the signers' [`Patch`]es.
    pub(crate) patch_nodes: Vec<Node>,
}

/// A [`SignerProof`] in a [`MultiSignature`], which keeps the nodes of the patches together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AssembledProof {
    pub(crate) signer: u64,
    pub(crate) signature: [u8; SIGNATURE_LENGTH],
    /// 0 without a patch.
    pub(crate) patch_length: u64,
}

/// One signer's part of a [`MultiSignature`], made by [`Hypercore::sign_for`]. Encode it to send it
/// to whoever assembles the parts.
///
/// [`Hypercore::sign_for`]: crate::Hypercore::sign_for
#[derive(Debug, Clone, PartialEq)]
pub struct SignerProof {
    /// Index in the manifest's signers.
    pub signer: u64,
    /// The signer's Ed25519 signature.
    pub signature: [u8; SIGNATURE_LENGTH],
    /// For a signature of more blocks than the shared core is to have. Made by
    /// [`Hypercore::patch_proof`].
    ///
    /// [`Hypercore::patch_proof`]: crate::Hypercore::patch_proof
    pub patch: Option<Patch>,
}

/// Shows that what a signer signed starts with the blocks of the shared core, so that the signature
/// counts for a manifest with [`allow_patch`](crate::Manifest::allow_patch).
#[derive(Debug, Clone, PartialEq)]
pub struct Patch {
    /// How many blocks were signed past the shared core's length.
    pub length: NonZeroU64,
    /// The merkle tree nodes that the shared core's tree lacks to become the tree that was signed.
    pub nodes: Vec<Node>,
}

impl MultiSignature {
    /// Puts together the proofs of different signers, as many as the manifest's quorum. JS
    /// `multisig.assemble`.
    ///
    /// They are not checked here, but when the signature is used.
    pub fn assemble(proofs: Vec<SignerProof>) -> Self {
        let assembled = proofs.iter().map(AssembledProof::from).collect();
        let mut indices_seen = HashSet::new();
        let patch_nodes = (proofs.into_iter())
            .filter_map(|proof| proof.patch)
            .flat_map(|patch| patch.nodes)
            .filter(|node| indices_seen.insert(node.index))
            .collect();
        Self {
            proofs: assembled,
            patch_nodes,
        }
    }
}

impl From<&SignerProof> for AssembledProof {
    fn from(proof: &SignerProof) -> Self {
        Self {
            signer: proof.signer,
            signature: proof.signature,
            patch_length: proof.patch.as_ref().map_or(0, |patch| patch.length.get()),
        }
    }
}

impl CompactEncoding for MultiSignature {
    fn encoded_size(&self) -> Result<usize, EncodingError> {
        Ok(sum_encoded_size!(self.proofs, self.patch_nodes))
    }

    fn encode<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a mut [u8], EncodingError> {
        Ok(map_encode!(buffer, self.proofs, self.patch_nodes))
    }

    fn decode(buffer: &[u8]) -> Result<(Self, &[u8]), EncodingError> {
        let ((proofs, patch_nodes), rest) = map_decode!(buffer, [Vec<AssembledProof>, Vec<Node>]);
        Ok((
            Self {
                proofs,
                patch_nodes,
            },
            rest,
        ))
    }
}

/// The same as in a [`MultiSignature`], followed by the patch's nodes if it has one. JS has no
/// encoding for this.
impl CompactEncoding for SignerProof {
    fn encoded_size(&self) -> Result<usize, EncodingError> {
        let nodes_size = match &self.patch {
            Some(patch) => patch.nodes.encoded_size()?,
            None => 0,
        };
        Ok(AssembledProof::from(self).encoded_size()? + nodes_size)
    }

    fn encode<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a mut [u8], EncodingError> {
        let rest = AssembledProof::from(self).encode(buffer)?;
        match &self.patch {
            Some(patch) => patch.nodes.encode(rest),
            None => Ok(rest),
        }
    }

    fn decode(buffer: &[u8]) -> Result<(Self, &[u8]), EncodingError> {
        let (proof, rest) = AssembledProof::decode(buffer)?;
        let AssembledProof {
            signer,
            signature,
            patch_length,
        } = proof;
        let (patch, rest) = match NonZeroU64::new(patch_length) {
            Some(length) => {
                let (nodes, rest) = Vec::<Node>::decode(rest)?;
                (Some(Patch { length, nodes }), rest)
            }
            None => (None, rest),
        };
        Ok((
            Self {
                signer,
                signature,
                patch,
            },
            rest,
        ))
    }
}

impl CompactEncoding for AssembledProof {
    fn encoded_size(&self) -> Result<usize, EncodingError> {
        Ok(sum_encoded_size!(self.signer, self.patch_length) + SIGNATURE_LENGTH)
    }

    fn encode<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a mut [u8], EncodingError> {
        let rest = self.signer.encode(buffer)?;
        let rest = write_array(&self.signature, rest)?;
        self.patch_length.encode(rest)
    }

    fn decode(buffer: &[u8]) -> Result<(Self, &[u8]), EncodingError> {
        let (signer, rest) = u64::decode(buffer)?;
        let (signature, rest) = take_array::<SIGNATURE_LENGTH>(rest)?;
        let (patch_length, rest) = u64::decode(rest)?;
        Ok((
            Self {
                signer,
                signature,
                patch_length,
            },
            rest,
        ))
    }
}

impl VecEncodable for AssembledProof {
    fn vec_encoded_size(vec: &[Self]) -> Result<usize, EncodingError> {
        let mut size = vec.len().encoded_size()?;
        for proof in vec {
            size += proof.encoded_size()?;
        }
        Ok(size)
    }
}
