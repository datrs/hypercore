//! Cryptographic functions.

mod hash;
mod key_pair;
mod manifest;
mod verifier;

pub use key_pair::{PartialKeypair, generate as generate_signing_key, sign, verify};
pub use manifest::{DEFAULT_NAMESPACE, Manifest, ManifestSigner, Prologue};
pub(crate) use verifier::Verifier;
