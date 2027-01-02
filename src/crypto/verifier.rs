//! Signs and verifies a core's merkle tree the way its manifest says. JS `lib/verifier.js`.
use compact_encoding::{CompactEncoding, EncodingError, as_array};
use ed25519_dalek::{SIGNATURE_LENGTH, Signature, SigningKey, VerifyingKey};
use hypercore_schema::Node;
use std::collections::HashMap;

use super::{
    Manifest, Prologue,
    hash::{compat_tree_signable, tree_signable},
    multisig::{MultiSignature, SignerProof},
    sign, verify,
};
use crate::{
    HypercoreError,
    tree::{MerkleTreeChangeset, end_of_upgrade},
};

/// Signs and verifies tree heads for one core, which has signers, a prologue, or both.
#[derive(Debug, Clone)]
pub(crate) struct Verifier {
    signers: Vec<VerifyingKey>,
    /// How many of `signers` must sign. 0 for a core that holds only its prologue.
    quorum: usize,
    scheme: SignatureScheme,
    patches: Patches,
    /// The tree the core's first blocks must hash to, which then needs no signature.
    prologue: Option<Prologue>,
}

#[derive(Debug, Clone)]
enum SignatureScheme {
    /// The core's key is its signer's public key. Signatures are bare Ed25519 signatures that do
    /// not cover the manifest.
    Compat,
    /// The core's key is this manifest hash. Signatures cover it, and are [`MultiSignature`]s even
    /// when there is one signer.
    ManifestHash([u8; 32]),
}

/// What the manifest's `allow_patch` says about a signature's patches.
#[derive(Debug, Clone, Copy)]
enum Patches {
    /// Every signer signs the core's tree itself. As in JS, a patch is not even an error.
    Ignored,
    /// A signer may have signed a longer tree, if a patch shows that it starts with the core's.
    Applied,
}

impl Verifier {
    /// The verifier for the core with this `key` and `manifest`. Fails if they do not belong
    /// together, if no signature could satisfy the manifest, or if it needs something not
    /// implemented yet.
    pub(crate) fn new(key: &[u8; 32], manifest: &Manifest) -> Result<Self, HypercoreError> {
        let (scheme, quorum, prologue) = if manifest.is_compat(key) {
            // As in JS, a compat core's manifest has nothing but its signer.
            (SignatureScheme::Compat, 1, None)
        } else if manifest.hash()? == *key {
            if manifest.version == 0 {
                return Err(bad_argument(
                    "Not supported yet: version 0 manifests on a non-compat core",
                ));
            }
            (
                SignatureScheme::ManifestHash(*key),
                checked_quorum(manifest)?,
                manifest.prologue.clone(),
            )
        } else {
            return Err(bad_argument("The manifest does not hash to the core's key"));
        };
        let signers = manifest
            .signers
            .iter()
            .map(|signer| VerifyingKey::from_bytes(&signer.public_key))
            .collect::<Result<_, _>>()
            .map_err(|_| bad_argument("A manifest signer's public key is not valid"))?;
        let patches = if manifest.allow_patch {
            Patches::Applied
        } else {
            Patches::Ignored
        };
        Ok(Self {
            signers,
            quorum,
            scheme,
            patches,
            prologue,
        })
    }

    /// The public key of the core's signer, if it has exactly one.
    pub(crate) fn only_signer(&self) -> Option<VerifyingKey> {
        match self.signers.as_slice() {
            [signer] => Some(*signer),
            _ => None,
        }
    }

    fn index_of_signer(&self, public_key: &VerifyingKey) -> Result<usize, HypercoreError> {
        (self.signers.iter())
            .position(|signer| signer == public_key)
            .ok_or_else(|| bad_argument("The key is not one of the manifest's signers"))
    }

    /// Fails if no signer has this `public_key`, or if its signature alone is not enough to change
    /// the core.
    pub(crate) fn check_signer_is_sufficient(
        &self,
        public_key: &VerifyingKey,
    ) -> Result<(), HypercoreError> {
        self.index_of_signer(public_key)?;
        if self.quorum != 1 {
            return Err(bad_argument(&format!(
                "One key pair can not sign for a quorum of {}",
                self.quorum
            )));
        }
        Ok(())
    }

    pub(crate) fn prologue(&self) -> Option<&Prologue> {
        self.prologue.as_ref()
    }

    /// Signs `tree`. Fails if `signing_key`'s signature is not
    /// enough, see [`Verifier::check_signer_is_sufficient`].
    pub(crate) fn sign(
        &self,
        signing_key: &SigningKey,
        tree: &MerkleTreeChangeset,
    ) -> Result<Box<[u8]>, HypercoreError> {
        self.check_signer_is_sufficient(&signing_key.verifying_key())?;
        let proof = self.sign_as_one_of_quorum(signing_key, tree)?;
        match self.scheme {
            SignatureScheme::Compat => Ok(proof.signature.into()),
            SignatureScheme::ManifestHash(_) => {
                Ok(MultiSignature::assemble(vec![proof]).to_encoded_bytes()?)
            }
        }
    }

    /// Signs like [`Verifier::sign`], but as one of the quorum, whose other signatures may still
    /// be missing.
    pub(crate) fn sign_as_one_of_quorum(
        &self,
        signing_key: &SigningKey,
        tree: &MerkleTreeChangeset,
    ) -> Result<SignerProof, HypercoreError> {
        let signer = self.index_of_signer(&signing_key.verifying_key())?;
        if let Some(prologue) = &self.prologue
            && tree.length < prologue.length
        {
            return Err(HypercoreError::InvalidOperation {
                context: format!(
                    "A core of {} blocks would be shorter than its prologue of {}",
                    tree.length, prologue.length
                ),
            });
        }
        let signature = sign(signing_key, &self.signable(tree)?).to_bytes();
        Ok(SignerProof {
            signer: signer as u64,
            signature,
            patch: None,
        })
    }

    /// Checks a signature made by [`Verifier::sign`], here or in JS. A tree as long as the
    /// prologue needs none, only the prologue's hash, unless it has forked. JS
    /// `Verifier.verify`.
    pub(crate) fn verify(
        &self,
        signature: &[u8],
        tree: &MerkleTreeChangeset,
    ) -> Result<(), HypercoreError> {
        if let Some(prologue) = &self.prologue
            && tree.length <= prologue.length
        {
            if tree.length < prologue.length {
                return Err(HypercoreError::InvalidSignature {
                    context: format!(
                        "A tree of {} blocks is shorter than the prologue of {}",
                        tree.length, prologue.length
                    ),
                });
            }
            if *tree.hash() != prologue.hash {
                return Err(HypercoreError::InvalidChecksum {
                    context: "The tree does not hash to the core's prologue".to_string(),
                });
            }
            if tree.fork == 0 {
                return Ok(());
            }
        }
        if self.quorum == 0 {
            return Err(invalid_signature(
                "A core with a quorum of 0 cannot change after its prologue",
            ));
        }
        match self.scheme {
            SignatureScheme::Compat => {
                let signature =
                    as_array::<SIGNATURE_LENGTH>(signature).map_err(|error| unparsable(&error))?;
                verify(
                    &self.signers[0],
                    &self.signable(tree)?,
                    Some(&Signature::from_bytes(signature)),
                )
            }
            SignatureScheme::ManifestHash(_) => self.verify_quorum(signature, tree),
        }
    }

    /// Checks that the first `quorum` proofs are by different signers. These are the rules of JS
    /// `Verifier._verifyMulti`, whose lines in v11.43.2 are given below as `L107`:
    /// <https://github.com/holepunchto/hypercore/blob/7207b4ba5be2b60fe3bc19c14439fa1725012ee5/lib/verifier.js#L103-L145>
    fn verify_quorum(
        &self,
        signature: &[u8],
        tree: &MerkleTreeChangeset,
    ) -> Result<(), HypercoreError> {
        let (signature, rest) =
            MultiSignature::decode(signature).map_err(|error| unparsable(&error))?;
        let MultiSignature {
            proofs,
            patch_nodes,
        } = signature;
        // Stricter than JS, which does not look at what follows.
        if !rest.is_empty() {
            return Err(invalid_signature("Bytes left over after the signature"));
        }
        // L107: there must be enough proofs. L112: those after the quorum are not looked at.
        let Some(proofs) = proofs.get(..self.quorum) else {
            return Err(invalid_signature(&format!(
                "{} signers signed, but the quorum is {}",
                proofs.len(),
                self.quorum
            )));
        };
        let signable = self.signable(tree)?;
        // L110: of several nodes with the same index, the last one counts.
        let patch_nodes: HashMap<u64, &Node> =
            patch_nodes.iter().map(|node| (node.index, node)).collect();
        let mut has_signed = vec![false; self.signers.len()];
        for proof in proofs {
            // L137: the signer must be in the manifest, and not have signed already.
            let index = usize::try_from(proof.signer)
                .ok()
                .filter(|index| *index < self.signers.len())
                .ok_or_else(|| invalid_signature(&format!("No signer {}", proof.signer)))?;
            if std::mem::replace(&mut has_signed[index], true) {
                return Err(invalid_signature(&format!("Signer {index} signed twice")));
            }
            // L141: one bad proof is enough to refuse the signature, even if good ones follow.
            let signer = &self.signers[index];
            let signature = Signature::from_bytes(&proof.signature);
            match (self.patches, proof.patch_length) {
                (Patches::Ignored, _) | (Patches::Applied, 0) => {
                    verify(signer, &signable, Some(&signature))?;
                }
                // L117: the signer signed this longer tree.
                (Patches::Applied, patch_length) => {
                    let patched = patched_tree(tree, patch_length, &patch_nodes)?;
                    verify(signer, &self.signable(&patched)?, Some(&signature))?;
                }
            }
        }
        Ok(())
    }

    fn signable(&self, tree: &MerkleTreeChangeset) -> Result<Box<[u8]>, EncodingError> {
        match &self.scheme {
            SignatureScheme::Compat => compat_tree_signable(&tree.hash(), tree.length, tree.fork),
            SignatureScheme::ManifestHash(manifest_hash) => {
                tree_signable(manifest_hash, &tree.hash(), tree.length, tree.fork)
            }
        }
    }
}

/// `tree` with `patch_length` more blocks, whose nodes are among `patch_nodes`. As the result has
/// `tree`'s own roots in it, a signature of it covers `tree` too. JS `generateUpgrade` and
/// `tree.verifyUpgrade`.
fn patched_tree(
    tree: &MerkleTreeChangeset,
    patch_length: u64,
    patch_nodes: &HashMap<u64, &Node>,
) -> Result<MerkleTreeChangeset, HypercoreError> {
    let length = end_of_upgrade(tree.length, patch_length)
        .map_err(|error| invalid_signature(&error.to_string()))?;
    let mut patched =
        MerkleTreeChangeset::new(tree.length, tree.byte_length, tree.fork, tree.roots.clone());
    patched.grow_to(length, |index| {
        (patch_nodes.get(&index).map(|node| (*node).clone()))
            .ok_or_else(|| invalid_signature(&format!("The patches have no node {index}")))
    })?;
    Ok(patched)
}

/// The manifest's quorum. Errors for one that no core could ever satisfy.
fn checked_quorum(manifest: &Manifest) -> Result<usize, HypercoreError> {
    let signer_count = manifest.signers.len();
    if manifest.quorum == 0 && manifest.prologue.is_none() {
        return Err(bad_argument(
            "A manifest without a prologue needs a quorum of at least 1",
        ));
    }
    usize::try_from(manifest.quorum)
        .ok()
        .filter(|quorum| *quorum <= signer_count)
        .ok_or_else(|| {
            bad_argument(&format!(
                "The manifest's quorum is {}, but it has {signer_count} signers",
                manifest.quorum
            ))
        })
}

fn unparsable(error: &EncodingError) -> HypercoreError {
    invalid_signature(&format!("Could not parse signature: {error}"))
}

fn invalid_signature(context: &str) -> HypercoreError {
    HypercoreError::InvalidSignature {
        context: context.to_string(),
    }
}

fn bad_argument(context: &str) -> HypercoreError {
    HypercoreError::BadArgument {
        context: context.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Patch, Prologue, generate_signing_key};
    use std::num::NonZeroU64;

    /// A tree of `length` different blocks.
    fn tree(length: u8, fork: u64) -> MerkleTreeChangeset {
        tree_of_blocks(0..length, fork)
    }

    /// As long as [`tree`], with other blocks.
    fn other_tree(length: u8, fork: u64) -> MerkleTreeChangeset {
        tree_of_blocks(100..100 + length, fork)
    }

    fn tree_of_blocks(blocks: std::ops::Range<u8>, fork: u64) -> MerkleTreeChangeset {
        let mut tree = MerkleTreeChangeset::new(0, 0, fork, vec![]);
        for block in blocks {
            tree.append(&[block]);
        }
        tree
    }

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
            let signature = verifier.sign(&signing_key, &tree(3, 1)).unwrap();
            verifier.verify(&signature, &tree(3, 1)).unwrap();
            verifier.verify(&signature, &other_tree(3, 1)).unwrap_err();
            verifier.verify(&signature, &tree(4, 1)).unwrap_err();
            verifier.verify(&signature, &tree(3, 2)).unwrap_err();
            other.verify(&signature, &tree(3, 1)).unwrap_err();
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
        let signature = verifier.sign(&signing_key, &tree(3, 0)).unwrap();
        other.verify(&signature, &tree(3, 0)).unwrap_err();
    }

    #[test]
    fn malformed_signatures_are_errors() {
        let signing_key = generate_signing_key();
        for verifier in compat_and_manifest_hash_verifiers(&signing_key) {
            let signature = verifier.sign(&signing_key, &tree(3, 0)).unwrap();
            let truncated = &signature[..signature.len() - 1];
            let extended = [&signature[..], &[0]].concat();
            for malformed in [&[][..], truncated, &extended] {
                verifier.verify(malformed, &tree(3, 0)).unwrap_err();
            }
        }
    }

    #[test]
    fn only_the_signer_can_sign() {
        for verifier in compat_and_manifest_hash_verifiers(&generate_signing_key()) {
            verifier
                .sign(&generate_signing_key(), &tree(3, 0))
                .unwrap_err();
        }
    }

    #[test]
    fn a_manifest_must_match_the_key_and_be_supported() {
        let single = Manifest::default_signer(generate_signing_key().verifying_key().to_bytes());
        Verifier::new(&[0; 32], &single).unwrap_err();

        let version_0 = Manifest {
            version: 0,
            ..single.clone()
        };
        let error = Verifier::new(&version_0.hash().unwrap(), &version_0).unwrap_err();
        assert!(error.to_string().contains("Not supported yet"), "{error}");

        let unsatisfiable = [
            Manifest {
                quorum: 0,
                ..single.clone()
            },
            Manifest {
                quorum: 2,
                ..single.clone()
            },
            Manifest {
                quorum: u64::MAX,
                ..single
            },
        ];
        for manifest in unsatisfiable {
            let error = Verifier::new(&manifest.hash().unwrap(), &manifest).unwrap_err();
            assert!(error.to_string().contains("quorum"), "{error}");
        }
    }

    /// Three signing keys, and the verifier of a core that `quorum` of them must sign.
    fn three_signers(quorum: u64) -> ([SigningKey; 3], Verifier) {
        let signing_keys = [(); 3].map(|()| generate_signing_key());
        let signers = signing_keys
            .iter()
            .flat_map(|key| Manifest::default_signer(key.verifying_key().to_bytes()).signers)
            .collect();
        let manifest = Manifest {
            quorum,
            signers,
            ..Manifest::default_signer([0; 32])
        };
        (signing_keys, verifier_of(&manifest))
    }

    /// A signature of `tree(3, 0)`, with a proof for each signer index and the key
    /// that signs as it.
    fn signature_by(verifier: &Verifier, signers: &[(u64, &SigningKey)]) -> Box<[u8]> {
        let signable = verifier.signable(&tree(3, 0)).unwrap();
        let proofs = signers
            .iter()
            .map(|(signer, signing_key)| SignerProof {
                signer: *signer,
                signature: sign(signing_key, &signable).to_bytes(),
                patch: None,
            })
            .collect();
        MultiSignature::assemble(proofs).to_encoded_bytes().unwrap()
    }

    #[test]
    fn a_quorum_of_different_signers_verifies_in_any_order() {
        let ([a, b, c], verifier) = three_signers(2);
        for signers in [
            &[(0, &a), (1, &b)][..],
            &[(2, &c), (0, &a)],
            &[(0, &a), (1, &b), (2, &c)],
            // As in JS, what comes after a quorum is not looked at.
            &[(0, &a), (1, &b), (1, &a)],
        ] {
            let signature = signature_by(&verifier, signers);
            verifier.verify(&signature, &tree(3, 0)).unwrap();
            verifier.verify(&signature, &tree(4, 0)).unwrap_err();
        }
    }

    #[test]
    fn less_than_a_quorum_of_different_signers_does_not_verify() {
        let ([a, b, _], verifier) = three_signers(2);
        let stranger = generate_signing_key();
        for signers in [
            &[][..],
            &[(0, &a)],
            // The same signer twice.
            &[(0, &a), (0, &a)],
            // The same key, as if it were another signer's.
            &[(0, &a), (1, &a)],
            &[(0, &a), (1, &stranger)],
            &[(0, &a), (3, &b)],
            &[(0, &a), (u64::MAX, &b)],
            // A bad proof before enough good ones, which JS refuses too.
            &[(2, &stranger), (0, &a), (1, &b)],
        ] {
            let signature = signature_by(&verifier, signers);
            verifier.verify(&signature, &tree(3, 0)).unwrap_err();
        }
    }

    /// The counts come from a peer, so nothing may be allocated for more than was sent.
    #[test]
    fn a_signature_claiming_too_many_proofs_is_an_error() {
        let (_, verifier) = three_signers(2);
        let signature = u64::MAX.to_encoded_bytes().unwrap();
        verifier.verify(&signature, &tree(3, 0)).unwrap_err();
    }

    #[test]
    fn one_key_signs_alone_only_for_a_quorum_of_one() {
        let (signing_keys, verifier) = three_signers(1);
        for signing_key in &signing_keys {
            let signature = verifier.sign(signing_key, &tree(3, 0)).unwrap();
            verifier.verify(&signature, &tree(3, 0)).unwrap();
        }
        let (signing_keys, verifier) = three_signers(2);
        verifier.sign(&signing_keys[0], &tree(3, 0)).unwrap_err();
    }

    /// The nodes come from a peer: a tree that they do not make out of the core's is not one that
    /// was signed.
    #[test]
    fn a_patch_must_lead_from_the_tree_to_what_was_signed() {
        let signing_key = generate_signing_key();
        let manifest = Manifest {
            allow_patch: true,
            ..Manifest::default_signer(signing_key.verifying_key().to_bytes())
        };
        let verifier = verifier_of(&manifest);
        // From 3 blocks to 6, the tree lacks block 3 and the parent of blocks 4 and 5.
        let signed = tree(6, 0);
        let node = |index| {
            (signed
                .nodes
                .iter()
                .find(|node| node.index == index)
                .unwrap())
            .clone()
        };
        let nodes = vec![node(6), node(9)];
        let signature_with = |patch_length: u64, nodes: Vec<Node>| {
            let mut proof = verifier
                .sign_as_one_of_quorum(&signing_key, &signed)
                .unwrap();
            proof.patch = NonZeroU64::new(patch_length).map(|length| Patch { length, nodes });
            MultiSignature::assemble(vec![proof])
                .to_encoded_bytes()
                .unwrap()
        };

        let signature = signature_with(3, nodes.clone());
        verifier.verify(&signature, &tree(3, 0)).unwrap();
        verifier.verify(&signature, &other_tree(3, 0)).unwrap_err();
        verifier.verify(&signature, &tree(2, 0)).unwrap_err();
        verifier.verify(&signature, &tree(3, 1)).unwrap_err();

        let altered = Node::new(9, vec![7; 32], 2);
        for (patch_length, nodes) in [
            (0, vec![]),
            (3, vec![]),
            (3, vec![node(6)]),
            (3, vec![node(6), altered]),
            (2, nodes.clone()),
            (4, nodes.clone()),
            (u64::MAX, nodes.clone()),
        ] {
            let signature = signature_with(patch_length, nodes);
            let error = verifier.verify(&signature, &tree(3, 0)).unwrap_err();
            assert!(
                matches!(error, HypercoreError::InvalidSignature { .. }),
                "{error}"
            );
        }
    }

    /// As in JS, which then checks the signature against the core's own tree.
    #[test]
    fn a_patch_is_ignored_unless_the_manifest_allows_it() {
        let signing_key = generate_signing_key();
        let [_, verifier] = compat_and_manifest_hash_verifiers(&signing_key);
        let signature_of = |signed: &MerkleTreeChangeset| {
            let mut proof = verifier
                .sign_as_one_of_quorum(&signing_key, signed)
                .unwrap();
            proof.patch = Some(Patch {
                length: NonZeroU64::MIN,
                nodes: tree(4, 0).nodes,
            });
            MultiSignature::assemble(vec![proof])
                .to_encoded_bytes()
                .unwrap()
        };
        let signature = signature_of(&tree(3, 0));
        verifier.verify(&signature, &tree(3, 0)).unwrap();
        let signature = signature_of(&tree(4, 0));
        verifier.verify(&signature, &tree(3, 0)).unwrap_err();
    }

    fn prologue_manifest(signer: Option<&SigningKey>) -> Manifest {
        let prologue = Some(Prologue {
            hash: (*tree(3, 0).hash()).try_into().unwrap(),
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
        assert_eq!(verifier.only_signer(), None);
        verifier.verify(&[], &tree(3, 0)).unwrap();
        verifier.verify(&[], &other_tree(3, 0)).unwrap_err();
        verifier.verify(&[], &tree(2, 0)).unwrap_err();
        verifier.verify(&[], &tree(3, 1)).unwrap_err();
        verifier.verify(&[], &tree(4, 0)).unwrap_err();
        verifier
            .sign(&generate_signing_key(), &tree(3, 0))
            .unwrap_err();
    }

    /// A core with a signer as well can go on after its prologue, but not end before it.
    #[test]
    fn a_signer_signs_from_the_prologue_on() {
        let signing_key = generate_signing_key();
        let verifier = verifier_of(&prologue_manifest(Some(&signing_key)));
        verifier.sign(&signing_key, &tree(2, 0)).unwrap_err();
        for length in [3, 4] {
            let signature = verifier.sign(&signing_key, &tree(length, 0)).unwrap();
            verifier.verify(&signature, &tree(length, 0)).unwrap();
        }
        verifier.verify(&[], &tree(4, 0)).unwrap_err();
        // A fork of the prologue's length needs the signature, and the hash.
        let signature = verifier.sign(&signing_key, &tree(3, 1)).unwrap();
        verifier.verify(&signature, &tree(3, 1)).unwrap();
        verifier.verify(&[], &tree(3, 1)).unwrap_err();
        verifier.verify(&signature, &other_tree(3, 1)).unwrap_err();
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
