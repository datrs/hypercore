//! The signature of a core whose key is its manifest's hash: one proof for each signer that signed.
//! Mirrors `multiSignature` in `lib/messages.js` of JS hypercore 11.
use compact_encoding::{
    CompactEncoding, EncodingError, VecEncodable, map_decode, map_encode, sum_encoded_size,
    take_array, write_array,
};
use ed25519_dalek::SIGNATURE_LENGTH;
use hypercore_schema::Node;

/// What JS `multisig.assemble` encodes and `multisig.inflate` decodes.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MultiSignature {
    pub(crate) proofs: Vec<SignerProof>,
    /// Tree nodes for proofs with a [`SignerProof::patch_length`]. Empty without `allow_patch`.
    pub(crate) patch_nodes: Vec<Node>,
}

/// One signer's part of a [`MultiSignature`].
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SignerProof {
    /// Index in the manifest's signers.
    pub(crate) signer: u64,
    pub(crate) signature: [u8; SIGNATURE_LENGTH],
    /// How many blocks past the tree's length were signed. Only used with `allow_patch`.
    pub(crate) patch_length: u64,
}

impl CompactEncoding for MultiSignature {
    fn encoded_size(&self) -> Result<usize, EncodingError> {
        Ok(sum_encoded_size!(self.proofs, self.patch_nodes))
    }

    fn encode<'a>(&self, buffer: &'a mut [u8]) -> Result<&'a mut [u8], EncodingError> {
        Ok(map_encode!(buffer, self.proofs, self.patch_nodes))
    }

    fn decode(buffer: &[u8]) -> Result<(Self, &[u8]), EncodingError> {
        let ((proofs, patch_nodes), rest) = map_decode!(buffer, [Vec<SignerProof>, Vec<Node>]);
        Ok((
            Self {
                proofs,
                patch_nodes,
            },
            rest,
        ))
    }
}

impl CompactEncoding for SignerProof {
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

impl VecEncodable for SignerProof {
    fn vec_encoded_size(vec: &[Self]) -> Result<usize, EncodingError> {
        let mut size = vec.len().encoded_size()?;
        for proof in vec {
            size += proof.encoded_size()?;
        }
        Ok(size)
    }
}
