#[cfg(feature = "cache")]
pub(crate) mod cache;
mod error;
mod node;
mod peer;
mod store;

pub use self::{error::HypercoreError, store::Store};
pub(crate) use self::{
    node::NodeByteRange,
    peer::ValuelessProof,
    store::{StoreInfo, StoreInfoInstruction, StoreInfoType},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BitfieldUpdate {
    pub(crate) drop: bool,
    pub(crate) start: u64,
    pub(crate) length: u64,
}
