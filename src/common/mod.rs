mod error;
mod peer;

pub use self::error::HypercoreError;
pub(crate) use self::peer::ValuelessProof;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BitfieldUpdate {
    pub(crate) drop: bool,
    pub(crate) start: u64,
    pub(crate) length: u64,
}
