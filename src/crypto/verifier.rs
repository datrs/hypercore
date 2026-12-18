//! Signs and verifies a core's merkle tree the way its manifest says. JS `lib/verifier.js`.
use compact_encoding::{CompactEncoding, EncodingError, as_array, take_array, to_encoded_bytes};
use ed25519_dalek::{SIGNATURE_LENGTH, Signature, SigningKey, VerifyingKey};

use super::{
    Manifest, Prologue,
    hash::{compat_tree_signable, tree_signable},
    sign, verify,
};
use crate::HypercoreError;

/// The signer index, and patch length, in a single signer's multisig proof.
const ONLY_SIGNER: u64 = 0;
const NO_PATCH: u64 = 0;

/// Signs and verifies tree heads for one core, which has a single signer, a prologue, or both.
#[derive(Debug, Clone)]
pub(crate) struct Verifier {
    /// None for a core that holds only its prologue, which no one can sign.
    signer: Option<VerifyingKey>,
    scheme: SignatureScheme,
    /// The tree the core's first blocks must hash to, which then needs no signature.
    prologue: Option<Prologue>,
}

#[derive(Debug, Clone)]
enum SignatureScheme {
    /// The core's key is its signer's public key. Signatures are bare Ed25519 signatures that do
    /// not cover the manifest.
    Compat,
    /// The core's key is this manifest hash. Signatures cover it, and are wrapped in JS's multisig
    /// encoding even though there is one signer.
    ManifestHash([u8; 32]),
}

impl Verifier {
    /// The verifier for the core with this `key` and `manifest`. Fails if they do not belong
    /// together, or if the manifest needs something not implemented yet.
    pub(crate) fn new(key: &[u8; 32], manifest: &Manifest) -> Result<Self, HypercoreError> {
        let (scheme, prologue) = if manifest.is_compat(key) {
            // As in JS, a compat core's manifest has nothing but its signer.
            (SignatureScheme::Compat, None)
        } else if manifest.hash()? == *key {
            check_supported(manifest)?;
            (
                SignatureScheme::ManifestHash(*key),
                manifest.prologue.clone(),
            )
        } else {
            return Err(bad_argument("The manifest does not hash to the core's key"));
        };
        let signer = manifest
            .signers
            .first()
            .map(|signer| VerifyingKey::from_bytes(&signer.public_key))
            .transpose()
            .map_err(|_| bad_argument("The manifest signer's public key is not valid"))?;
        Ok(Self {
            signer,
            scheme,
            prologue,
        })
    }

    /// The public key of the core's one signer, if it has one.
    pub(crate) fn signer(&self) -> Option<VerifyingKey> {
        self.signer
    }

    pub(crate) fn prologue(&self) -> Option<&Prologue> {
        self.prologue.as_ref()
    }

    /// Signs the tree with this root `tree_hash`. Fails if `signing_key` is not the signer's.
    pub(crate) fn sign(
        &self,
        signing_key: &SigningKey,
        tree_hash: &[u8],
        length: u64,
        fork: u64,
    ) -> Result<Box<[u8]>, HypercoreError> {
        if Some(signing_key.verifying_key()) != self.signer {
            return Err(bad_argument("The key pair is not the manifest's signer"));
        }
        if let Some(prologue) = &self.prologue
            && length < prologue.length
        {
            return Err(HypercoreError::InvalidOperation {
                context: format!(
                    "A core of {length} blocks would be shorter than its prologue of {}",
                    prologue.length
                ),
            });
        }
        let signature = sign(signing_key, &self.signable(tree_hash, length, fork)?).to_bytes();
        match self.scheme {
            SignatureScheme::Compat => Ok(signature.into()),
            SignatureScheme::ManifestHash(_) => Ok(assemble_single_signature(&signature)?),
        }
    }

    /// Checks a signature made by [`Verifier::sign`], here or in JS. A tree as long as the
    /// prologue needs none, only the prologue's hash, unless it has forked. JS
    /// `Verifier.verify`.
    pub(crate) fn verify(
        &self,
        signature: &[u8],
        tree_hash: &[u8],
        length: u64,
        fork: u64,
    ) -> Result<(), HypercoreError> {
        if let Some(prologue) = &self.prologue
            && length <= prologue.length
        {
            if length < prologue.length {
                return Err(HypercoreError::InvalidSignature {
                    context: format!(
                        "A tree of {length} blocks is shorter than the prologue of {}",
                        prologue.length
                    ),
                });
            }
            if tree_hash != prologue.hash {
                return Err(HypercoreError::InvalidChecksum {
                    context: "The tree does not hash to the core's prologue".to_string(),
                });
            }
            if fork == 0 {
                return Ok(());
            }
        }
        let Some(signer) = &self.signer else {
            return Err(HypercoreError::InvalidSignature {
                context: "A core without a signer cannot change after its prologue".to_string(),
            });
        };
        let signature = match self.scheme {
            SignatureScheme::Compat => as_array::<SIGNATURE_LENGTH>(signature).copied(),
            SignatureScheme::ManifestHash(_) => inflate_single_signature(signature),
        }
        .map_err(|error| HypercoreError::InvalidSignature {
            context: format!("Could not parse signature: {error}"),
        })?;
        verify(
            signer,
            &self.signable(tree_hash, length, fork)?,
            Some(&Signature::from_bytes(&signature)),
        )
    }

    fn signable(
        &self,
        tree_hash: &[u8],
        length: u64,
        fork: u64,
    ) -> Result<Box<[u8]>, EncodingError> {
        match &self.scheme {
            SignatureScheme::Compat => compat_tree_signable(tree_hash, length, fork),
            SignatureScheme::ManifestHash(manifest_hash) => {
                tree_signable(manifest_hash, tree_hash, length, fork)
            }
        }
    }
}

/// Errors for what JS verifies and we do not yet.
fn check_supported(manifest: &Manifest) -> Result<(), HypercoreError> {
    let one_signer = manifest.signers.len() == 1 && manifest.quorum == 1;
    let only_a_prologue =
        manifest.signers.is_empty() && manifest.quorum == 0 && manifest.prologue.is_some();
    let unsupported = if manifest.version == 0 {
        "version 0 manifests on a non-compat core"
    } else if !one_signer && !only_a_prologue {
        "manifests without either one signer and a quorum of 1, or no signer and a prologue"
    } else if manifest.allow_patch {
        "manifests with allow_patch"
    } else {
        return Ok(());
    };
    Err(bad_argument(&format!("Not supported yet: {unsupported}")))
}

/// JS `multisig.assemble([{ signer: 0, signature, patch: 0, nodes: null }])`: a list of one proof,
/// then an empty list of patch nodes.
fn assemble_single_signature(
    signature: &[u8; SIGNATURE_LENGTH],
) -> Result<Box<[u8]>, EncodingError> {
    let (proof_count, patch_node_count) = (1u64, 0u64);
    Ok(to_encoded_bytes!(
        proof_count,
        ONLY_SIGNER,
        signature,
        NO_PATCH,
        patch_node_count
    ))
}

/// The inverse of [`assemble_single_signature`]. Anything else cannot come from a core with one
/// signer and no patches.
fn inflate_single_signature(assembled: &[u8]) -> Result<[u8; SIGNATURE_LENGTH], EncodingError> {
    let (proof_count, rest) = u64::decode(assembled)?;
    let (signer, rest) = u64::decode(rest)?;
    let (signature, rest) = take_array::<SIGNATURE_LENGTH>(rest)?;
    let (patch, rest) = u64::decode(rest)?;
    let (patch_node_count, rest) = u64::decode(rest)?;
    if (proof_count, signer, patch, patch_node_count) != (1, ONLY_SIGNER, NO_PATCH, 0)
        || !rest.is_empty()
    {
        return Err(EncodingError::invalid_data(
            "expected one proof by signer 0 without patches",
        ));
    }
    Ok(signature)
}

fn bad_argument(context: &str) -> HypercoreError {
    HypercoreError::BadArgument {
        context: context.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Prologue, generate_signing_key};

    const TREE_HASH: [u8; 32] = [5; 32];

    fn compat_and_manifest_hash_verifiers(signing_key: &SigningKey) -> [Verifier; 2] {
        let public_key = signing_key.verifying_key().to_bytes();
        let manifest = Manifest::default_signer(public_key);
        [
            Verifier::new(&public_key, &manifest).unwrap(),
            Verifier::new(&manifest.hash().unwrap(), &manifest).unwrap(),
        ]
    }

    #[test]
    fn a_signature_covers_the_hash_length_fork_and_scheme() {
        let signing_key = generate_signing_key();
        let [compat, manifest_hash] = compat_and_manifest_hash_verifiers(&signing_key);
        for (verifier, other) in [(&compat, &manifest_hash), (&manifest_hash, &compat)] {
            let signature = verifier.sign(&signing_key, &TREE_HASH, 3, 1).unwrap();
            verifier.verify(&signature, &TREE_HASH, 3, 1).unwrap();
            verifier.verify(&signature, &[6; 32], 3, 1).unwrap_err();
            verifier.verify(&signature, &TREE_HASH, 4, 1).unwrap_err();
            verifier.verify(&signature, &TREE_HASH, 3, 2).unwrap_err();
            other.verify(&signature, &TREE_HASH, 3, 1).unwrap_err();
        }
    }

    /// The same signer with another namespace is another core, whose signatures do not carry over.
    #[test]
    fn a_signature_covers_the_manifest() {
        let signing_key = generate_signing_key();
        let [_, verifier] = compat_and_manifest_hash_verifiers(&signing_key);
        let mut other_manifest = Manifest::default_signer(signing_key.verifying_key().to_bytes());
        other_manifest.signers[0].namespace = [1; 32];
        let other = Verifier::new(&other_manifest.hash().unwrap(), &other_manifest).unwrap();
        let signature = verifier.sign(&signing_key, &TREE_HASH, 3, 0).unwrap();
        other.verify(&signature, &TREE_HASH, 3, 0).unwrap_err();
    }

    #[test]
    fn malformed_signatures_are_errors() {
        let signing_key = generate_signing_key();
        for verifier in compat_and_manifest_hash_verifiers(&signing_key) {
            let signature = verifier.sign(&signing_key, &TREE_HASH, 3, 0).unwrap();
            let truncated = &signature[..signature.len() - 1];
            let extended = [&signature[..], &[0]].concat();
            for malformed in [&[][..], truncated, &extended] {
                verifier.verify(malformed, &TREE_HASH, 3, 0).unwrap_err();
            }
        }
    }

    #[test]
    fn only_the_signer_can_sign() {
        for verifier in compat_and_manifest_hash_verifiers(&generate_signing_key()) {
            verifier
                .sign(&generate_signing_key(), &TREE_HASH, 3, 0)
                .unwrap_err();
        }
    }

    #[test]
    fn a_manifest_must_match_the_key_and_be_supported() {
        let single = Manifest::default_signer(generate_signing_key().verifying_key().to_bytes());
        Verifier::new(&[0; 32], &single).unwrap_err();

        let mut two_signers = single.clone();
        two_signers.signers.push(single.signers[0].clone());
        let unsupported = [
            Manifest {
                version: 0,
                ..single.clone()
            },
            two_signers,
            Manifest {
                quorum: 0,
                ..single.clone()
            },
            Manifest {
                allow_patch: true,
                ..single.clone()
            },
            // Nothing could ever verify.
            Manifest {
                quorum: 0,
                signers: vec![],
                ..single
            },
        ];
        for manifest in unsupported {
            let error = Verifier::new(&manifest.hash().unwrap(), &manifest).unwrap_err();
            assert!(error.to_string().contains("Not supported yet"), "{error}");
        }
    }

    fn prologue_manifest(signer: Option<&SigningKey>) -> Manifest {
        let prologue = Some(Prologue {
            hash: TREE_HASH,
            length: 3,
        });
        match signer {
            Some(signer) => Manifest {
                prologue,
                ..Manifest::default_signer(signer.verifying_key().to_bytes())
            },
            None => Manifest {
                quorum: 0,
                signers: vec![],
                prologue,
                ..Manifest::default_signer([0; 32])
            },
        }
    }

    fn verifier_of(manifest: &Manifest) -> Verifier {
        Verifier::new(&manifest.hash().unwrap(), manifest).unwrap()
    }

    /// As in JS: a tree as long as the prologue needs only its hash, and no signature unless it
    /// has forked. Without a signer nothing else verifies.
    #[test]
    fn a_prologue_proves_its_tree_without_a_signature() {
        let verifier = verifier_of(&prologue_manifest(None));
        assert_eq!(verifier.signer(), None);
        verifier.verify(&[], &TREE_HASH, 3, 0).unwrap();
        verifier.verify(&[], &[6; 32], 3, 0).unwrap_err();
        verifier.verify(&[], &TREE_HASH, 2, 0).unwrap_err();
        verifier.verify(&[], &TREE_HASH, 3, 1).unwrap_err();
        verifier.verify(&[], &TREE_HASH, 4, 0).unwrap_err();
        verifier
            .sign(&generate_signing_key(), &TREE_HASH, 3, 0)
            .unwrap_err();
    }

    /// A core with a signer as well can go on after its prologue, but not end before it.
    #[test]
    fn a_signer_signs_from_the_prologue_on() {
        let signing_key = generate_signing_key();
        let verifier = verifier_of(&prologue_manifest(Some(&signing_key)));
        verifier.sign(&signing_key, &TREE_HASH, 2, 0).unwrap_err();
        for length in [3, 4] {
            let signature = verifier.sign(&signing_key, &TREE_HASH, length, 0).unwrap();
            verifier.verify(&signature, &TREE_HASH, length, 0).unwrap();
        }
        verifier.verify(&[], &TREE_HASH, 4, 0).unwrap_err();
        // A fork of the prologue's length needs the signature, and the hash.
        let signature = verifier.sign(&signing_key, &TREE_HASH, 3, 1).unwrap();
        verifier.verify(&signature, &TREE_HASH, 3, 1).unwrap();
        verifier.verify(&[], &TREE_HASH, 3, 1).unwrap_err();
        verifier.verify(&signature, &[6; 32], 3, 1).unwrap_err();
    }

    /// A compat core's key is its signer, whatever else its manifest has, as in JS.
    #[test]
    fn a_compat_core_has_no_prologue() {
        let signing_key = generate_signing_key();
        let manifest = prologue_manifest(Some(&signing_key));
        let public_key = signing_key.verifying_key().to_bytes();
        let verifier = Verifier::new(&public_key, &manifest).unwrap();
        assert!(verifier.prologue().is_none());
    }
}
