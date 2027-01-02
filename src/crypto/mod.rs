//! Cryptographic functions.

mod hash;
mod key_pair;
mod multisig;
mod verifier;

pub use hypercore_schema::{DEFAULT_NAMESPACE, Manifest, ManifestSigner, Prologue};
pub use key_pair::{PartialKeypair, generate as generate_signing_key, sign, verify};
pub use multisig::{MultiSignature, Patch, SignerProof};
pub(crate) use verifier::Verifier;
