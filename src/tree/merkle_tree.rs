use compact_encoding::{
    EncodingError, FixedWidthEncoding, FixedWidthU64, as_array, map_decode, to_encoded_bytes,
};
use futures::future::Either;
use intmap::IntMap;
#[cfg(feature = "cache")]
use moka::sync::Cache;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[cfg(feature = "cache")]
use crate::common::cache::CacheOptions;
use crate::{
    Store,
    common::{HypercoreError, NodeByteRange, StoreInfo, StoreInfoInstruction, ValuelessProof},
    crypto::Verifier,
    oplog::HeaderTree,
};
use hypercore_schema::{
    DataBlock, DataHash, DataSeek, DataUpgrade, Hash, Node, Proof, RequestBlock, RequestSeek,
    RequestUpgrade,
};

use super::MerkleTreeChangeset;

/// Merkle tree.
/// See https://github.com/hypercore-protocol/hypercore/blob/master/lib/merkle-tree.js
#[derive(Debug)]
pub(crate) struct MerkleTree {
    pub(crate) roots: Vec<Node>,
    pub(crate) length: u64,
    pub(crate) byte_length: u64,
    pub(crate) fork: u64,
    pub(crate) signature: Option<Box<[u8]>>,
    unflushed: IntMap<u64, Node>,
    /// Nodes already handed to storage by [`MerkleTree::flush`], kept until their write has
    /// landed. Without these, a lookup between `flush` and the end of its write finds the
    /// node in neither `unflushed` nor storage. Oldest first.
    flushes_in_flight: Vec<FlushInFlight>,
    truncated: bool,
    truncate_to: u64,
    #[cfg(feature = "cache")]
    node_cache: Option<Cache<u64, Node>>,
}

const NODE_SIZE: u64 = 40;

/// The most blocks a core can have. JS hypercore counts them with doubles, which are exact up to
/// 2^53, so no core from JS is longer. A length a peer sends is checked against it before any
/// arithmetic, as flat-tree indices are twice a length and its iterator sums them unchecked.
const MAX_CORE_LENGTH: u64 = 1 << 53;

/// The nodes of one [`MerkleTree::flush`], readable until `written` is set.
#[derive(Debug)]
struct FlushInFlight {
    nodes: IntMap<u64, Node>,
    written: Arc<AtomicBool>,
}

/// What [`MerkleTree::flush`] hands to storage. Set `written` once `infos` are written, so the
/// tree can stop holding those nodes in memory.
#[derive(Debug)]
pub(crate) struct TreeFlush {
    pub(crate) infos: Box<[StoreInfo]>,
    pub(crate) written: Arc<AtomicBool>,
}

impl MerkleTree {
    /// Opens MerkleTree, based on read infos.
    pub(crate) fn open(
        header_tree: &HeaderTree,
        infos: Option<&[StoreInfo]>,
        #[cfg(feature = "cache")] node_cache_options: &Option<CacheOptions>,
    ) -> Result<Either<Box<[StoreInfoInstruction]>, Self>, HypercoreError> {
        match infos {
            None => {
                let root_indices = get_root_indices(&header_tree.length);

                Ok(Either::Left(
                    root_indices
                        .iter()
                        .map(|&index| {
                            StoreInfoInstruction::new_content(
                                Store::Tree,
                                NODE_SIZE * index,
                                NODE_SIZE,
                            )
                        })
                        .collect::<Vec<StoreInfoInstruction>>()
                        .into_boxed_slice(),
                ))
            }
            Some(infos) => {
                let root_indices = get_root_indices(&header_tree.length);

                let mut roots: Vec<Node> = Vec::with_capacity(infos.len());
                let mut byte_length: u64 = 0;
                let mut length: u64 = 0;

                for i in 0..root_indices.len() {
                    let index = root_indices[i];
                    if index != index_from_info(&infos[i]) {
                        return Err(HypercoreError::CorruptStorage {
                            store: Store::Tree,
                            context: Some(
                                "Given slices vector not in the correct order".to_string(),
                            ),
                        });
                    }
                    let data = infos[i].data.as_ref().unwrap();
                    let node = node_from_bytes(&index, data)?;
                    byte_length += node.length;
                    // This is totalSpan in Javascript
                    length += 2 * ((node.index - length) + 1);

                    roots.push(node);
                }
                if length > 0 {
                    length /= 2;
                }
                let signature =
                    (!header_tree.signature.is_empty()).then(|| header_tree.signature.clone());

                Ok(Either::Right(Self {
                    #[cfg(feature = "cache")]
                    node_cache: node_cache_options
                        .as_ref()
                        .map(|opts| opts.to_node_cache(roots.clone())),
                    roots,
                    length,
                    byte_length,
                    fork: header_tree.fork,
                    unflushed: IntMap::new(),
                    flushes_in_flight: Vec::new(),
                    truncated: false,
                    truncate_to: 0,
                    signature,
                }))
            }
        }
    }

    /// Initialize a changeset for this tree.
    /// This is called batch() in Javascript, see:
    /// https://github.com/hypercore-protocol/hypercore/blob/master/lib/merkle-tree.js
    pub(crate) fn changeset(&self) -> MerkleTreeChangeset {
        MerkleTreeChangeset::new(self.length, self.byte_length, self.fork, self.roots.clone())
    }

    /// Commit a created changeset to the tree.
    pub(crate) fn commit(&mut self, changeset: MerkleTreeChangeset) -> Result<(), HypercoreError> {
        if !self.commitable(&changeset) {
            return Err(HypercoreError::InvalidOperation {
                context: "Tree was modified during changeset, refusing to commit".to_string(),
            });
        }

        if changeset.upgraded {
            self.commit_truncation(&changeset);

            self.roots = changeset.roots;
            self.length = changeset.length;
            self.byte_length = changeset.byte_length;
            self.fork = changeset.fork;
            self.signature = changeset.signature;
        }

        for node in changeset.nodes {
            self.unflushed.insert(node.index, node);
        }

        Ok(())
    }

    /// Flush committed made changes to the tree
    pub(crate) fn flush(&mut self) -> TreeFlush {
        self.flushes_in_flight
            .retain(|flush| !flush.written.load(Ordering::Acquire));
        let mut infos_to_flush: Vec<StoreInfo> = Vec::new();
        if self.truncated {
            infos_to_flush.extend(self.flush_truncation());
        }
        infos_to_flush.extend(self.flush_nodes());
        let written = Arc::new(AtomicBool::new(false));
        let nodes = std::mem::replace(&mut self.unflushed, IntMap::new());
        if !nodes.is_empty() {
            self.flushes_in_flight.push(FlushInFlight {
                nodes,
                written: written.clone(),
            });
        }
        TreeFlush {
            infos: infos_to_flush.into_boxed_slice(),
            written,
        }
    }

    /// Get storage byte range of given hypercore index
    pub(crate) fn byte_range(
        &self,
        hypercore_index: u64,
        infos: Option<&[StoreInfo]>,
    ) -> Result<Either<Box<[StoreInfoInstruction]>, NodeByteRange>, HypercoreError> {
        let index = self.validate_hypercore_index(hypercore_index)?;
        // Get nodes out of incoming infos
        let nodes: IntMap<u64, Option<Node>> = self.infos_to_nodes(infos)?;

        // Start with getting the requested node, which will get the length
        // of the byte range
        let length_result = self.required_node(index, &nodes)?;

        // As for the offset, that might require fetching a lot more nodes whose
        // lengths to sum
        let offset_result = self.byte_offset_from_nodes(index, &nodes)?;

        // Construct response of either instructions (Left) or the result (Right)
        let mut instructions: Vec<StoreInfoInstruction> = Vec::new();
        let mut byte_range = NodeByteRange {
            index: 0,
            length: 0,
        };
        match length_result {
            Either::Left(instruction) => {
                instructions.push(instruction);
            }
            Either::Right(node) => {
                byte_range.length = node.length;
            }
        }
        match offset_result {
            Either::Left(offset_instructions) => {
                instructions.extend(offset_instructions);
            }
            Either::Right(offset) => {
                byte_range.index = offset;
            }
        }

        if instructions.is_empty() {
            Ok(Either::Right(byte_range))
        } else {
            Ok(Either::Left(instructions.into_boxed_slice()))
        }
    }

    /// Get the byte offset given hypercore index
    pub(crate) fn byte_offset(
        &self,
        hypercore_index: u64,
        infos: Option<&[StoreInfo]>,
    ) -> Result<Either<Box<[StoreInfoInstruction]>, u64>, HypercoreError> {
        let index = self.validate_hypercore_index(hypercore_index)?;
        self.byte_offset_from_index(index, infos)
    }

    /// Get the byte offset of hypercore index in a changeset
    pub(crate) fn byte_offset_in_changeset(
        &self,
        hypercore_index: u64,
        changeset: &MerkleTreeChangeset,
        infos: Option<&[StoreInfo]>,
    ) -> Result<Either<Box<[StoreInfoInstruction]>, u64>, HypercoreError> {
        if self.length == hypercore_index {
            return Ok(Either::Right(self.byte_length));
        }
        let index = hypercore_index_into_merkle_tree_index(hypercore_index);
        let mut iter = flat_tree::Iterator::new(index);
        let mut tree_offset = 0;
        let mut is_right = false;
        let mut parent: Option<Node> = None;
        for node in &changeset.nodes {
            if node.index == iter.index() {
                if is_right && let Some(parent) = parent {
                    tree_offset += node.length - parent.length;
                }
                parent = Some(node.clone());
                is_right = iter.is_right();
                iter.parent();
            }
        }

        let search_index = if let Some(parent) = parent {
            let r = changeset
                .roots
                .iter()
                .position(|root| root.index == parent.index);
            if let Some(r) = r {
                for root in self.roots.iter().take(r) {
                    tree_offset += root.length;
                }
                return Ok(Either::Right(tree_offset));
            }
            parent.index
        } else {
            index
        };

        match self.byte_offset_from_index(search_index, infos)? {
            Either::Left(instructions) => Ok(Either::Left(instructions)),
            Either::Right(offset) => Ok(Either::Right(offset + tree_offset)),
        }
    }

    pub(crate) fn add_node(&mut self, node: Node) {
        self.unflushed.insert(node.index, node);
    }

    pub(crate) fn truncate(
        &self,
        length: u64,
        fork: u64,
        infos: Option<&[StoreInfo]>,
    ) -> Result<Either<Box<[StoreInfoInstruction]>, MerkleTreeChangeset>, HypercoreError> {
        let head = length * 2;
        let mut full_roots = vec![];
        flat_tree::full_roots(head, &mut full_roots);
        let nodes: IntMap<u64, Option<Node>> = self.infos_to_nodes(infos)?;
        let mut changeset = self.changeset();

        let mut instructions: Vec<StoreInfoInstruction> = Vec::new();
        for (i, root) in full_roots.iter().enumerate() {
            if i < changeset.roots.len() && changeset.roots[i].index == *root {
                continue;
            }
            while changeset.roots.len() > i {
                changeset.roots.pop();
            }

            let node_or_instruction = self.required_node(*root, &nodes)?;
            match node_or_instruction {
                Either::Left(instruction) => {
                    instructions.push(instruction);
                }
                Either::Right(node) => {
                    changeset.roots.push(node);
                }
            }
        }

        if instructions.is_empty() {
            while changeset.roots.len() > full_roots.len() {
                changeset.roots.pop();
            }
            changeset.fork = fork;
            changeset.length = length;
            changeset.ancestors = length;
            changeset.byte_length = changeset
                .roots
                .iter()
                .fold(0, |acc, node| acc + node.length);
            changeset.upgraded = true;
            Ok(Either::Right(changeset))
        } else {
            Ok(Either::Left(instructions.into_boxed_slice()))
        }
    }

    /// Creates valueless proof from requests.
    /// TODO: This is now just a clone of javascript's
    /// https://github.com/holepunchto/hypercore/blob/9ce03363cb8938dbab53baba7d7cc9dde0508a7e/lib/merkle-tree.js#L1181
    /// The implementation should be rewritten to make it clearer.
    pub(crate) fn create_valueless_proof(
        &self,
        block: Option<&RequestBlock>,
        hash: Option<&RequestBlock>,
        seek: Option<&RequestSeek>,
        upgrade: Option<&RequestUpgrade>,
        infos: Option<&[StoreInfo]>,
    ) -> Result<Either<Box<[StoreInfoInstruction]>, ValuelessProof>, HypercoreError> {
        let nodes: IntMap<u64, Option<Node>> = self.infos_to_nodes(infos)?;
        let mut instructions: Vec<StoreInfoInstruction> = Vec::new();
        let fork = self.fork;
        let signature = self.signature.as_deref();
        let head = 2 * self.length;
        let (from, to) = if let Some(upgrade) = upgrade.as_ref() {
            let from = upgrade.start * 2;
            (from, from + upgrade.length * 2)
        } else {
            (0, head)
        };
        let indexed = normalize_indexed(block, hash);

        if from >= to || to > head {
            return Err(HypercoreError::InvalidOperation {
                context: "Invalid upgrade".to_string(),
            });
        }

        let mut sub_tree = head;
        let mut p = LocalProof {
            seek: None,
            nodes: None,
            upgrade: None,
            additional_upgrade: None,
        };
        let mut untrusted_sub_tree = false;
        if let Some(indexed) = indexed.as_ref() {
            if seek.is_some() && upgrade.is_some() && indexed.index >= from {
                return Err(HypercoreError::InvalidOperation {
                    context: "Cannot both do a seek and block/hash request when upgrading"
                        .to_string(),
                });
            }

            if let Some(upgrade) = upgrade.as_ref() {
                untrusted_sub_tree = indexed.last_index < upgrade.start;
            } else {
                untrusted_sub_tree = true;
            }

            if untrusted_sub_tree {
                sub_tree = nodes_to_root(indexed.index, indexed.nodes, to)?;
                let seek_root = if let Some(seek) = seek.as_ref() {
                    let index_or_instructions =
                        self.seek_untrusted_tree(sub_tree, seek.bytes, &nodes)?;
                    match index_or_instructions {
                        Either::Left(new_instructions) => {
                            instructions.extend(new_instructions);
                            return Ok(Either::Left(instructions.into_boxed_slice()));
                        }
                        Either::Right(index) => index,
                    }
                } else {
                    head
                };
                if let Either::Left(new_instructions) = self.block_and_seek_proof(
                    Some(indexed),
                    seek.is_some(),
                    seek_root,
                    sub_tree,
                    &mut p,
                    &nodes,
                )? {
                    instructions.extend(new_instructions);
                }
            } else if upgrade.is_some() {
                sub_tree = indexed.index;
            }
        }
        if !untrusted_sub_tree && let Some(seek) = seek.as_ref() {
            let index_or_instructions = self.seek_from_head(to, seek.bytes, &nodes)?;
            sub_tree = match index_or_instructions {
                Either::Left(new_instructions) => {
                    instructions.extend(new_instructions);
                    return Ok(Either::Left(instructions.into_boxed_slice()));
                }
                Either::Right(index) => index,
            };
        }

        if upgrade.is_some() {
            if let Either::Left(new_instructions) = self.upgrade_proof(
                indexed.as_ref(),
                seek.is_some(),
                from,
                to,
                sub_tree,
                &mut p,
                &nodes,
            )? {
                instructions.extend(new_instructions);
            }

            if head > to
                && let Either::Left(new_instructions) =
                    self.additional_upgrade_proof(to, head, &mut p, &nodes)?
            {
                instructions.extend(new_instructions);
            }
        }

        if instructions.is_empty() {
            let (data_block, data_hash): (Option<DataHash>, Option<DataHash>) =
                if let Some(block) = block.as_ref() {
                    (
                        Some(DataHash {
                            index: block.index,
                            nodes: p.nodes.expect("nodes need to be present"),
                        }),
                        None,
                    )
                } else if let Some(hash) = hash.as_ref() {
                    (
                        None,
                        Some(DataHash {
                            index: hash.index,
                            nodes: p.nodes.expect("nodes need to be set"),
                        }),
                    )
                } else {
                    (None, None)
                };

            let data_seek: Option<DataSeek> = if let Some(seek) = seek.as_ref() {
                p.seek.map(|p_seek| DataSeek {
                    bytes: seek.bytes,
                    nodes: p_seek,
                })
            } else {
                None
            };

            let data_upgrade: Option<DataUpgrade> = if let Some(upgrade) = upgrade.as_ref() {
                Some(DataUpgrade {
                    start: upgrade.start,
                    length: upgrade.length,
                    nodes: p.upgrade.expect("nodes need to be set"),
                    additional_nodes: p.additional_upgrade.unwrap_or_default(),
                    // A core holding only its prologue has none, and JS sends it as empty too.
                    signature: signature.map(<[u8]>::to_vec).unwrap_or_default(),
                })
            } else {
                None
            };

            Ok(Either::Right(ValuelessProof {
                fork,
                block: data_block,
                hash: data_hash,
                seek: data_seek,
                upgrade: data_upgrade,
            }))
        } else {
            Ok(Either::Left(instructions.into_boxed_slice()))
        }
    }

    /// Verifies a proof received from a peer.
    pub(crate) fn verify_proof(
        &self,
        proof: &Proof,
        verifier: Option<&Verifier>,
        infos: Option<&[StoreInfo]>,
    ) -> Result<Either<Box<[StoreInfoInstruction]>, MerkleTreeChangeset>, HypercoreError> {
        let nodes: IntMap<u64, Option<Node>> = self.infos_to_nodes(infos)?;
        let mut instructions: Vec<StoreInfoInstruction> = Vec::new();
        let mut changeset = self.changeset();

        let mut unverified_block_root_node = verify_tree(
            proof.block.as_ref(),
            proof.hash.as_ref(),
            proof.seek.as_ref(),
            &mut changeset,
        )?;
        if let Some(upgrade) = proof.upgrade.as_ref()
            && verify_upgrade(
                proof.fork,
                upgrade,
                unverified_block_root_node.as_ref(),
                verifier,
                &mut changeset,
            )?
        {
            unverified_block_root_node = None;
        }

        if let Some(unverified_block_root_node) = unverified_block_root_node {
            let node_or_instruction =
                self.required_node(unverified_block_root_node.index, &nodes)?;
            match node_or_instruction {
                Either::Left(instruction) => {
                    instructions.push(instruction);
                }
                Either::Right(verified_block_root_node) => {
                    if verified_block_root_node.hash != unverified_block_root_node.hash {
                        return Err(HypercoreError::InvalidChecksum {
                            context: format!(
                                "Invalid checksum at node {}, store {}",
                                unverified_block_root_node.index,
                                Store::Tree
                            ),
                        });
                    }
                }
            }
        }

        if instructions.is_empty() {
            Ok(Either::Right(changeset))
        } else {
            Ok(Either::Left(instructions.into_boxed_slice()))
        }
    }

    /// Attempts to get missing nodes from given index. NB: must be called in a loop.
    pub(crate) fn missing_nodes(
        &self,
        index: u64,
        infos: Option<&[StoreInfo]>,
    ) -> Result<Either<Box<[StoreInfoInstruction]>, u64>, HypercoreError> {
        let head = 2 * self.length;
        let mut iter = flat_tree::Iterator::new(index);
        let iter_right_span = iter.index() + iter.factor() / 2 - 1;

        // If the index is not in the current tree, we do not know how many missing nodes there are...
        if iter_right_span >= head {
            return Ok(Either::Right(0));
        }

        let nodes: IntMap<u64, Option<Node>> = self.infos_to_nodes(infos)?;
        let mut count: u64 = 0;
        while !iter.contains(head) {
            match self.optional_node(iter.index(), &nodes)? {
                Either::Left(instruction) => {
                    return Ok(Either::Left(vec![instruction].into_boxed_slice()));
                }
                Either::Right(value) => {
                    if value.is_none() {
                        count += 1;
                        iter.parent();
                    } else {
                        break;
                    }
                }
            }
        }
        Ok(Either::Right(count))
    }

    /// Is the changeset commitable to given tree
    pub(crate) fn commitable(&self, changeset: &MerkleTreeChangeset) -> bool {
        let correct_length: bool = if changeset.upgraded {
            changeset.original_tree_length == self.length
        } else {
            changeset.original_tree_length <= self.length
        };
        changeset.original_tree_fork == self.fork && correct_length
    }

    fn commit_truncation(&mut self, changeset: &MerkleTreeChangeset) {
        if changeset.ancestors < changeset.original_tree_length {
            if changeset.ancestors > 0 {
                let head = 2 * changeset.ancestors;
                let mut iter = flat_tree::Iterator::new(head - 2);
                loop {
                    let index = iter.index();
                    if iter.contains(head) && index < head {
                        self.unflushed.insert(index, Node::new_blank(index));
                    }

                    if iter.offset() == 0 {
                        break;
                    }
                    iter.parent();
                }
            }

            self.truncate_to = if self.truncated {
                std::cmp::min(self.truncate_to, changeset.ancestors)
            } else {
                changeset.ancestors
            };

            self.truncated = true;
            self.unflushed
                .retain(|index, _| index < 2 * changeset.ancestors);
            for flush in &mut self.flushes_in_flight {
                flush
                    .nodes
                    .retain(|index, _| index < 2 * changeset.ancestors);
            }
        }
    }

    pub(crate) fn flush_truncation(&mut self) -> Vec<StoreInfo> {
        let offset = if self.truncate_to == 0 {
            0
        } else {
            (self.truncate_to - 1) * 80 + 40
        };
        self.truncate_to = 0;
        self.truncated = false;
        vec![StoreInfo::new_truncate(Store::Tree, offset)]
    }

    fn flush_nodes(&self) -> Vec<StoreInfo> {
        let mut infos_to_flush: Vec<StoreInfo> = Vec::with_capacity(self.unflushed.len());
        for (_, node) in self.unflushed.iter() {
            let buffer = (|| {
                let hash = as_array::<32>(&node.hash)?;
                Ok::<Box<[u8]>, EncodingError>(to_encoded_bytes!(
                    node.length.as_fixed_width(),
                    hash
                ))
            })()
            .expect("Encoding u64 should not fail");
            infos_to_flush.push(StoreInfo::new_content(Store::Tree, node.index * 40, buffer));
        }
        infos_to_flush
    }

    /// Validates given hypercore index and returns tree index
    fn validate_hypercore_index(&self, hypercore_index: u64) -> Result<u64, HypercoreError> {
        // Converts a hypercore index into a merkle tree index
        let index = hypercore_index_into_merkle_tree_index(hypercore_index);

        // Check bounds
        let head = 2 * self.length;
        let compare_index = if index & 1 == 0 {
            index
        } else {
            flat_tree::right_span(index)
        };
        if compare_index >= head {
            return Err(HypercoreError::BadArgument {
                context: format!("Hypercore index {hypercore_index} is out of bounds"),
            });
        }
        Ok(index)
    }

    fn byte_offset_from_index(
        &self,
        index: u64,
        infos: Option<&[StoreInfo]>,
    ) -> Result<Either<Box<[StoreInfoInstruction]>, u64>, HypercoreError> {
        // Get nodes out of incoming infos
        let nodes: IntMap<u64, Option<Node>> = self.infos_to_nodes(infos)?;
        // Get offset
        let offset_result = self.byte_offset_from_nodes(index, &nodes)?;
        // Get offset
        match offset_result {
            Either::Left(offset_instructions) => {
                Ok(Either::Left(offset_instructions.into_boxed_slice()))
            }
            Either::Right(offset) => Ok(Either::Right(offset)),
        }
    }

    fn byte_offset_from_nodes(
        &self,
        index: u64,
        nodes: &IntMap<u64, Option<Node>>,
    ) -> Result<Either<Vec<StoreInfoInstruction>, u64>, HypercoreError> {
        let index = if (index & 1) == 1 {
            flat_tree::left_span(index)
        } else {
            index
        };
        let mut head: u64 = 0;
        let mut offset: u64 = 0;

        for root_node in &self.roots {
            head += 2 * ((root_node.index - head) + 1);

            if index >= head {
                offset += root_node.length;
                continue;
            }
            let mut iter = flat_tree::Iterator::new(root_node.index);

            let mut instructions: Vec<StoreInfoInstruction> = Vec::new();
            while iter.index() != index {
                if index < iter.index() {
                    iter.left_child();
                } else {
                    let left_child = iter.left_child();
                    let node_or_instruction = self.required_node(left_child, nodes)?;
                    match node_or_instruction {
                        Either::Left(instruction) => {
                            instructions.push(instruction);
                        }
                        Either::Right(node) => {
                            offset += node.length;
                        }
                    }
                    iter.sibling();
                }
            }
            return if instructions.is_empty() {
                Ok(Either::Right(offset))
            } else {
                Ok(Either::Left(instructions))
            };
        }

        Err(HypercoreError::BadArgument {
            context: format!("Could not calculate byte offset for index {index}"),
        })
    }

    fn required_node(
        &self,
        index: u64,
        nodes: &IntMap<u64, Option<Node>>,
    ) -> Result<Either<StoreInfoInstruction, Node>, HypercoreError> {
        match self.node(index, nodes, false)? {
            Either::Left(value) => Ok(Either::Left(value)),
            Either::Right(node) => {
                if let Some(node) = node {
                    Ok(Either::Right(node))
                } else {
                    Err(HypercoreError::InvalidOperation {
                        context: format!("Node at {} is required, store {}", index, Store::Tree),
                    })
                }
            }
        }
    }

    fn optional_node(
        &self,
        index: u64,
        nodes: &IntMap<u64, Option<Node>>,
    ) -> Result<Either<StoreInfoInstruction, Option<Node>>, HypercoreError> {
        self.node(index, nodes, true)
    }

    fn node(
        &self,
        index: u64,
        nodes: &IntMap<u64, Option<Node>>,
        allow_miss: bool,
    ) -> Result<Either<StoreInfoInstruction, Option<Node>>, HypercoreError> {
        // First check the cache
        #[cfg(feature = "cache")]
        if let Some(node_cache) = &self.node_cache
            && let Some(node) = node_cache.get(&index)
        {
            return Ok(Either::Right(Some(node)));
        }

        // Then check if unflushed has the node
        if let Some(node) = self.unflushed.get(index) {
            if node.blank || (self.truncated && node.index >= 2 * self.truncate_to) {
                // The node is either blank or being deleted
                return if allow_miss {
                    Ok(Either::Right(None))
                } else {
                    Err(HypercoreError::InvalidOperation {
                        context: format!(
                            "Could not load node: {}, store {}, unflushed",
                            index,
                            Store::Tree
                        ),
                    })
                };
            }
            return Ok(Either::Right(Some(node.clone())));
        }

        // Then nodes whose flush to storage may not have landed yet, newest first
        if let Some(node) = self
            .flushes_in_flight
            .iter()
            .rev()
            .find_map(|flush| flush.nodes.get(index))
        {
            return Ok(Either::Right(Some(node.clone())));
        }

        // Then check if it's in the incoming nodes
        let result = nodes.get(index);
        if let Some(node_maybe) = result {
            if let Some(node) = node_maybe {
                if node.blank {
                    return if allow_miss {
                        Ok(Either::Right(None))
                    } else {
                        Err(HypercoreError::InvalidOperation {
                            context: format!(
                                "Could not load node: {}, store {}, blank",
                                index,
                                Store::Tree
                            ),
                        })
                    };
                }
                return Ok(Either::Right(Some(node.clone())));
            } else if allow_miss {
                return Ok(Either::Right(None));
            } else {
                return Err(HypercoreError::InvalidOperation {
                    context: format!(
                        "Could not load node: {}, store {}, empty",
                        index,
                        Store::Tree
                    ),
                });
            }
        }

        // If not, return an instruction
        let offset = 40 * index;
        let length = 40;
        let info = if allow_miss {
            StoreInfoInstruction::new_content_allow_miss(Store::Tree, offset, length)
        } else {
            StoreInfoInstruction::new_content(Store::Tree, offset, length)
        };
        Ok(Either::Left(info))
    }

    fn seek_from_head(
        &self,
        head: u64,
        bytes: u64,
        nodes: &IntMap<u64, Option<Node>>,
    ) -> Result<Either<Vec<StoreInfoInstruction>, u64>, HypercoreError> {
        let mut instructions: Vec<StoreInfoInstruction> = Vec::new();
        let mut roots = vec![];
        flat_tree::full_roots(head, &mut roots);
        let mut bytes = bytes;

        for root in roots {
            let node_or_instruction = self.required_node(root, nodes)?;
            match node_or_instruction {
                Either::Left(instruction) => {
                    instructions.push(instruction);
                }
                Either::Right(node) => {
                    if bytes == node.length {
                        return Ok(Either::Right(root));
                    }
                    if bytes > node.length {
                        bytes -= node.length;
                        continue;
                    }
                    let instructions_or_result = self.seek_trusted_tree(root, bytes, nodes)?;
                    return match instructions_or_result {
                        Either::Left(new_instructions) => {
                            instructions.extend(new_instructions);
                            Ok(Either::Left(instructions))
                        }
                        Either::Right(index) => Ok(Either::Right(index)),
                    };
                }
            }
        }

        if instructions.is_empty() {
            Ok(Either::Right(head))
        } else {
            Ok(Either::Left(instructions))
        }
    }

    /// Trust that bytes are within the root tree and find the block at bytes.
    fn seek_trusted_tree(
        &self,
        root: u64,
        bytes: u64,
        nodes: &IntMap<u64, Option<Node>>,
    ) -> Result<Either<Vec<StoreInfoInstruction>, u64>, HypercoreError> {
        if bytes == 0 {
            return Ok(Either::Right(root));
        }
        let mut iter = flat_tree::Iterator::new(root);
        let mut instructions: Vec<StoreInfoInstruction> = Vec::new();
        let mut bytes = bytes;
        while iter.index() & 1 != 0 {
            let node_or_instruction = self.optional_node(iter.left_child(), nodes)?;
            match node_or_instruction {
                Either::Left(instruction) => {
                    instructions.push(instruction);
                    // Need to break immediately because it is unknown
                    // if this node is the one that will match. This means
                    // this function needs to be called in a loop where incoming
                    // nodes increase with each call.
                    break;
                }
                Either::Right(node) => {
                    if let Some(node) = node {
                        if node.length == bytes {
                            return Ok(Either::Right(iter.index()));
                        }
                        if node.length > bytes {
                            continue;
                        }
                        bytes -= node.length;
                        iter.sibling();
                    } else {
                        iter.parent();
                        return Ok(Either::Right(iter.index()));
                    }
                }
            }
        }
        if instructions.is_empty() {
            Ok(Either::Right(iter.index()))
        } else {
            Ok(Either::Left(instructions))
        }
    }

    /// Try to find the block at bytes without trusting that it *is* within the root passed.
    fn seek_untrusted_tree(
        &self,
        root: u64,
        bytes: u64,
        nodes: &IntMap<u64, Option<Node>>,
    ) -> Result<Either<Vec<StoreInfoInstruction>, u64>, HypercoreError> {
        let mut instructions: Vec<StoreInfoInstruction> = Vec::new();
        let offset_or_instructions = self.byte_offset_from_nodes(root, nodes)?;
        let mut bytes = bytes;
        match offset_or_instructions {
            Either::Left(new_instructions) => {
                instructions.extend(new_instructions);
            }
            Either::Right(offset) => {
                if offset > bytes {
                    return Err(HypercoreError::InvalidOperation {
                        context: "Invalid seek, wrong offset".to_string(),
                    });
                }
                if offset == bytes {
                    return Ok(Either::Right(root));
                }
                bytes -= offset;
                let node_or_instruction = self.required_node(root, nodes)?;
                match node_or_instruction {
                    Either::Left(instruction) => {
                        instructions.push(instruction);
                    }
                    Either::Right(node) => {
                        if node.length <= bytes {
                            return Err(HypercoreError::InvalidOperation {
                                context: "Invalid seek, wrong length".to_string(),
                            });
                        }
                    }
                }
            }
        }
        // Until the offset (and the root) are known, `bytes` is not yet relative to `root`, so
        // seeking now could finish from in-memory nodes with the wrong answer.
        if !instructions.is_empty() {
            return Ok(Either::Left(instructions));
        }
        self.seek_trusted_tree(root, bytes, nodes)
    }

    fn block_and_seek_proof(
        &self,
        indexed: Option<&NormalizedIndexed>,
        is_seek: bool,
        seek_root: u64,
        root: u64,
        p: &mut LocalProof,
        nodes: &IntMap<u64, Option<Node>>,
    ) -> Result<Either<Vec<StoreInfoInstruction>, ()>, HypercoreError> {
        if let Some(indexed) = indexed {
            let mut iter = flat_tree::Iterator::new(indexed.index);
            let mut instructions: Vec<StoreInfoInstruction> = Vec::new();
            let mut p_nodes: Vec<Node> = Vec::new();

            if !indexed.value {
                let node_or_instruction = self.required_node(iter.index(), nodes)?;
                match node_or_instruction {
                    Either::Left(instruction) => {
                        instructions.push(instruction);
                    }
                    Either::Right(node) => {
                        p_nodes.push(node);
                    }
                }
            }
            while iter.index() != root {
                iter.sibling();
                if is_seek && iter.contains(seek_root) && iter.index() != seek_root {
                    let success_or_instruction =
                        self.seek_proof(seek_root, iter.index(), p, nodes)?;
                    if let Either::Left(new_instructions) = success_or_instruction {
                        instructions.extend(new_instructions);
                    }
                } else {
                    let node_or_instruction = self.required_node(iter.index(), nodes)?;
                    match node_or_instruction {
                        Either::Left(instruction) => {
                            instructions.push(instruction);
                        }
                        Either::Right(node) => {
                            p_nodes.push(node);
                        }
                    }
                }

                iter.parent();
            }
            p.nodes = Some(p_nodes);
            if instructions.is_empty() {
                Ok(Either::Right(()))
            } else {
                Ok(Either::Left(instructions))
            }
        } else {
            self.seek_proof(seek_root, root, p, nodes)
        }
    }

    fn seek_proof(
        &self,
        seek_root: u64,
        root: u64,
        p: &mut LocalProof,
        nodes: &IntMap<u64, Option<Node>>,
    ) -> Result<Either<Vec<StoreInfoInstruction>, ()>, HypercoreError> {
        let mut iter = flat_tree::Iterator::new(seek_root);
        let mut instructions: Vec<StoreInfoInstruction> = Vec::new();
        let mut seek_nodes: Vec<Node> = Vec::new();
        let node_or_instruction = self.required_node(iter.index(), nodes)?;
        match node_or_instruction {
            Either::Left(instruction) => {
                instructions.push(instruction);
            }
            Either::Right(node) => {
                seek_nodes.push(node);
            }
        }

        while iter.index() != root {
            iter.sibling();
            let node_or_instruction = self.required_node(iter.index(), nodes)?;
            match node_or_instruction {
                Either::Left(instruction) => {
                    instructions.push(instruction);
                }
                Either::Right(node) => {
                    seek_nodes.push(node);
                }
            }
            iter.parent();
        }
        p.seek = Some(seek_nodes);
        if instructions.is_empty() {
            Ok(Either::Right(()))
        } else {
            Ok(Either::Left(instructions))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn upgrade_proof(
        &self,
        indexed: Option<&NormalizedIndexed>,
        is_seek: bool,
        from: u64,
        to: u64,
        sub_tree: u64,
        p: &mut LocalProof,
        nodes: &IntMap<u64, Option<Node>>,
    ) -> Result<Either<Vec<StoreInfoInstruction>, ()>, HypercoreError> {
        let mut instructions: Vec<StoreInfoInstruction> = Vec::new();
        let mut upgrade: Vec<Node> = Vec::new();
        let mut has_upgrade = false;

        if from == 0 {
            has_upgrade = true;
        }

        let mut iter = flat_tree::Iterator::new(0);
        let mut has_full_root = iter.full_root(to);
        while has_full_root {
            // check if they already have the node
            if iter.index() + iter.factor() / 2 < from {
                iter.next_tree();
                has_full_root = iter.full_root(to);
                continue;
            }

            // connect existing tree
            if !has_upgrade && iter.contains(from - 2) {
                has_upgrade = true;
                let root = iter.index();
                let target = from - 2;

                iter.seek(target);

                while iter.index() != root {
                    iter.sibling();
                    if iter.index() > target {
                        if p.nodes.is_none() && p.seek.is_none() && iter.contains(sub_tree) {
                            let success_or_instructions = self.block_and_seek_proof(
                                indexed,
                                is_seek,
                                sub_tree,
                                iter.index(),
                                p,
                                nodes,
                            )?;
                            if let Either::Left(new_instructions) = success_or_instructions {
                                instructions.extend(new_instructions);
                            }
                        } else {
                            let node_or_instruction = self.required_node(iter.index(), nodes)?;
                            match node_or_instruction {
                                Either::Left(instruction) => {
                                    instructions.push(instruction);
                                }
                                Either::Right(node) => upgrade.push(node),
                            }
                        }
                    }
                    iter.parent();
                }

                iter.next_tree();
                has_full_root = iter.full_root(to);
                continue;
            }

            if !has_upgrade {
                has_upgrade = true;
            }

            // if the subtree included is a child of this tree, include that one
            // instead of a dup node
            if p.nodes.is_none() && p.seek.is_none() && iter.contains(sub_tree) {
                let success_or_instructions =
                    self.block_and_seek_proof(indexed, is_seek, sub_tree, iter.index(), p, nodes)?;
                if let Either::Left(new_instructions) = success_or_instructions {
                    instructions.extend(new_instructions);
                }
                iter.next_tree();
                has_full_root = iter.full_root(to);
                continue;
            }

            // add root (can be optimised since the root might be in tree.roots)
            let node_or_instruction = self.required_node(iter.index(), nodes)?;
            match node_or_instruction {
                Either::Left(instruction) => {
                    instructions.push(instruction);
                }
                Either::Right(node) => upgrade.push(node),
            }

            iter.next_tree();
            has_full_root = iter.full_root(to);
        }

        if has_upgrade {
            p.upgrade = Some(upgrade);
        }

        if instructions.is_empty() {
            Ok(Either::Right(()))
        } else {
            Ok(Either::Left(instructions))
        }
    }

    fn additional_upgrade_proof(
        &self,
        from: u64,
        to: u64,
        p: &mut LocalProof,
        nodes: &IntMap<u64, Option<Node>>,
    ) -> Result<Either<Vec<StoreInfoInstruction>, ()>, HypercoreError> {
        let mut instructions: Vec<StoreInfoInstruction> = Vec::new();
        let mut additional_upgrade: Vec<Node> = Vec::new();
        let mut has_additional_upgrade = false;

        if from == 0 {
            has_additional_upgrade = true;
        }

        let mut iter = flat_tree::Iterator::new(0);
        let mut has_full_root = iter.full_root(to);
        while has_full_root {
            // check if they already have the node
            if iter.index() + iter.factor() / 2 < from {
                iter.next_tree();
                has_full_root = iter.full_root(to);
                continue;
            }

            // connect existing tree
            if !has_additional_upgrade && iter.contains(from - 2) {
                has_additional_upgrade = true;
                let root = iter.index();
                let target = from - 2;

                iter.seek(target);

                while iter.index() != root {
                    iter.sibling();
                    if iter.index() > target {
                        let node_or_instruction = self.required_node(iter.index(), nodes)?;
                        match node_or_instruction {
                            Either::Left(instruction) => {
                                instructions.push(instruction);
                            }
                            Either::Right(node) => additional_upgrade.push(node),
                        }
                    }
                    iter.parent();
                }

                iter.next_tree();
                has_full_root = iter.full_root(to);
                continue;
            }

            if !has_additional_upgrade {
                has_additional_upgrade = true;
            }

            // add root (can be optimised since the root is in tree.roots)
            let node_or_instruction = self.required_node(iter.index(), nodes)?;
            match node_or_instruction {
                Either::Left(instruction) => {
                    instructions.push(instruction);
                }
                Either::Right(node) => additional_upgrade.push(node),
            }

            iter.next_tree();
            has_full_root = iter.full_root(to);
        }

        if has_additional_upgrade {
            p.additional_upgrade = Some(additional_upgrade);
        }

        if instructions.is_empty() {
            Ok(Either::Right(()))
        } else {
            Ok(Either::Left(instructions))
        }
    }

    fn infos_to_nodes(
        &self,
        infos: Option<&[StoreInfo]>,
    ) -> Result<IntMap<u64, Option<Node>>, HypercoreError> {
        match infos {
            Some(infos) => {
                let mut nodes: IntMap<u64, Option<Node>> = IntMap::with_capacity(infos.len());
                for info in infos {
                    let index = index_from_info(info);
                    if !info.miss {
                        let node = node_from_bytes(&index, info.data.as_ref().unwrap())?;
                        #[cfg(feature = "cache")]
                        if !node.blank
                            && let Some(node_cache) = &self.node_cache
                        {
                            node_cache.insert(node.index, node.clone())
                        }
                        nodes.insert(index, Some(node));
                    } else {
                        nodes.insert(index, None);
                    }
                }
                Ok(nodes)
            }
            None => Ok(IntMap::new()),
        }
    }
}

/// Converts a hypercore index into a merkle tree index. In the flat tree
/// representation, the leaves are in the even numbers, and the parents
/// odd. That's why we need to double the hypercore index value to get
/// the right merkle tree index.
fn hypercore_index_into_merkle_tree_index(hypercore_index: u64) -> u64 {
    2 * hypercore_index
}

fn verify_tree(
    block: Option<&DataBlock>,
    hash: Option<&DataHash>,
    seek: Option<&DataSeek>,
    changeset: &mut MerkleTreeChangeset,
) -> Result<Option<Node>, HypercoreError> {
    let untrusted_node: Option<NormalizedData> = normalize_data(block, hash);

    if untrusted_node.is_none() {
        let no_seek = if let Some(seek) = seek.as_ref() {
            seek.nodes.is_empty()
        } else {
            true
        };
        if no_seek {
            return Ok(None);
        }
    }

    let mut root: Option<Node> = None;

    if let Some(seek) = seek
        && !seek.nodes.is_empty()
    {
        let mut iter = flat_tree::Iterator::new(seek.nodes[0].index);
        let mut q = NodeQueue::new(seek.nodes.clone(), None);
        let node = q.shift(iter.index())?;
        let mut current_root: Node = node.clone();
        changeset.nodes.push(node);
        while q.length > 0 {
            let node = q.shift(iter.sibling())?;
            let parent_node = parent_node(iter.parent(), &current_root, &node);
            current_root = parent_node.clone();
            changeset.nodes.push(node);
            changeset.nodes.push(parent_node);
        }
        root = Some(current_root);
    }

    if let Some(untrusted_node) = untrusted_node {
        let mut iter = flat_tree::Iterator::new(untrusted_node.index);

        let mut q = NodeQueue::new(untrusted_node.nodes, root);
        let node: Node = if let Some(value) = untrusted_node.value {
            block_node(iter.index(), &value)
        } else {
            q.shift(iter.index())?
        };
        let mut current_root = node.clone();
        changeset.nodes.push(node);
        while q.length > 0 {
            let node = q.shift(iter.sibling())?;
            let parent_node = parent_node(iter.parent(), &current_root, &node);
            current_root = parent_node.clone();
            changeset.nodes.push(node);
            changeset.nodes.push(parent_node);
        }
        root = Some(current_root);
    }
    Ok(root)
}

fn verify_upgrade(
    fork: u64,
    upgrade: &DataUpgrade,
    block_root: Option<&Node>,
    verifier: Option<&Verifier>,
    changeset: &mut MerkleTreeChangeset,
) -> Result<bool, HypercoreError> {
    let end = upgrade
        .start
        .checked_add(upgrade.length)
        .filter(|end| *end <= MAX_CORE_LENGTH)
        .ok_or_else(|| HypercoreError::InvalidOperation {
            context: format!(
                "An upgrade of {} blocks from block {} goes past {MAX_CORE_LENGTH}, the most a \
                 core can have",
                upgrade.length, upgrade.start
            ),
        })?;
    let prologue = verifier.and_then(Verifier::prologue);
    // The prologue's hash says nothing about part of its tree, so a peer must send all of it.
    if let Some(prologue) = prologue
        && upgrade.start < prologue.length
        && (upgrade.start != 0 || upgrade.length < prologue.length)
    {
        return Err(HypercoreError::InvalidOperation {
            context: format!(
                "An upgrade of blocks {}..{} does not cover the prologue of {}",
                upgrade.start, end, prologue.length
            ),
        });
    }
    let mut q = if let Some(block_root) = block_root {
        NodeQueue::new(upgrade.nodes.clone(), Some(block_root.clone()))
    } else {
        NodeQueue::new(upgrade.nodes.clone(), None)
    };
    let mut grow: bool = !changeset.roots.is_empty();
    let mut i: usize = 0;
    let to: u64 = 2 * end;
    let mut iter = flat_tree::Iterator::new(0);
    while iter.full_root(to) {
        if i < changeset.roots.len() && changeset.roots[i].index == iter.index() {
            i += 1;
            iter.next_tree();
            continue;
        }
        if grow {
            grow = false;
            let root_index = iter.index();
            if i < changeset.roots.len() {
                iter.seek(changeset.roots[changeset.roots.len() - 1].index);
                while iter.index() != root_index {
                    changeset.append_root(q.shift(iter.sibling())?, &mut iter);
                }
                iter.next_tree();
                continue;
            }
        }
        changeset.append_root(q.shift(iter.index())?, &mut iter);
        iter.next_tree();
    }
    // Before additional nodes take the tree past the prologue, where only its signature is checked.
    if let Some(prologue) = prologue
        && changeset.length == prologue.length
        && *changeset.hash() != prologue.hash
    {
        return Err(HypercoreError::InvalidChecksum {
            context: "The upgrade does not hash to the core's prologue".to_string(),
        });
    }
    let extra = &upgrade.additional_nodes;

    iter.seek(changeset.roots[changeset.roots.len() - 1].index);
    i = 0;

    while i < extra.len() && extra[i].index == iter.sibling() {
        changeset.append_root(extra[i].clone(), &mut iter);
        i += 1;
    }

    while i < extra.len() {
        let node = extra[i].clone();
        i += 1;
        while node.index != iter.index() {
            if iter.factor() == 2 {
                return Err(HypercoreError::InvalidOperation {
                    context: format!("Unexpected node: {}, store: {}", node.index, Store::Tree),
                });
            }
            iter.left_child();
        }
        changeset.append_root(node, &mut iter);
        iter.sibling();
    }
    changeset.fork = fork;
    let verifier = verifier.ok_or_else(|| HypercoreError::InvalidOperation {
        context: "Can not verify an upgrade without the core's manifest".to_string(),
    })?;
    changeset.verify_and_set_signature(&upgrade.signature, verifier)?;
    Ok(q.extra.is_none())
}

fn get_root_indices(header_tree_length: &u64) -> Vec<u64> {
    let mut roots = vec![];
    flat_tree::full_roots(header_tree_length * 2, &mut roots);
    roots
}

fn index_from_info(info: &StoreInfo) -> u64 {
    info.index / NODE_SIZE
}

fn node_from_bytes(index: &u64, data: &[u8]) -> Result<Node, HypercoreError> {
    let len_buf = &data[..8];
    let hash = &data[8..];
    let len = map_decode!(len_buf, [FixedWidthU64<'_>]).0.0;
    Ok(Node::new(*index, hash.to_vec(), len))
}

#[derive(Debug, Copy, Clone)]
struct NormalizedIndexed {
    value: bool,
    index: u64,
    nodes: u64,
    last_index: u64,
}

fn normalize_indexed(
    block: Option<&RequestBlock>,
    hash: Option<&RequestBlock>,
) -> Option<NormalizedIndexed> {
    if let Some(block) = block {
        Some(NormalizedIndexed {
            value: true,
            index: block.index * 2,
            nodes: block.nodes,
            last_index: block.index,
        })
    } else {
        hash.map(|hash| NormalizedIndexed {
            value: false,
            index: hash.index,
            nodes: hash.nodes,
            last_index: flat_tree::right_span(hash.index) / 2,
        })
    }
}

#[derive(Debug, Clone)]
struct NormalizedData {
    value: Option<Vec<u8>>,
    index: u64,
    nodes: Vec<Node>,
}

fn normalize_data(block: Option<&DataBlock>, hash: Option<&DataHash>) -> Option<NormalizedData> {
    if let Some(block) = block {
        Some(NormalizedData {
            value: Some(block.value.clone()),
            index: block.index * 2,
            nodes: block.nodes.clone(),
        })
    } else {
        hash.map(|hash| NormalizedData {
            value: None,
            index: hash.index,
            nodes: hash.nodes.clone(),
        })
    }
}

/// Struct to use for local building of proof
#[derive(Debug, Clone)]
struct LocalProof {
    seek: Option<Vec<Node>>,
    nodes: Option<Vec<Node>>,
    upgrade: Option<Vec<Node>>,
    additional_upgrade: Option<Vec<Node>>,
}

fn nodes_to_root(index: u64, nodes: u64, head: u64) -> Result<u64, HypercoreError> {
    let mut iter = flat_tree::Iterator::new(index);
    for _ in 0..nodes {
        iter.parent();
        if iter.contains(head) {
            return Err(HypercoreError::InvalidOperation {
                context: format!(
                    "Nodes is out of bounds, index: {index}, nodes: {nodes}, head {head}"
                ),
            });
        }
    }
    Ok(iter.index())
}

fn parent_node(index: u64, left: &Node, right: &Node) -> Node {
    Node::new(
        index,
        Hash::parent(left, right).as_bytes().to_vec(),
        left.length + right.length,
    )
}

fn block_node(index: u64, value: &[u8]) -> Node {
    Node::new(
        index,
        Hash::data(value).as_bytes().to_vec(),
        value.len() as u64,
    )
}

/// Node queue
struct NodeQueue {
    i: usize,
    nodes: Vec<Node>,
    extra: Option<Node>,
    length: usize,
}
impl NodeQueue {
    fn new(nodes: Vec<Node>, extra: Option<Node>) -> Self {
        let length = nodes.len() + if extra.is_some() { 1 } else { 0 };
        Self {
            i: 0,
            nodes,
            extra,
            length,
        }
    }
    fn shift(&mut self, index: u64) -> Result<Node, HypercoreError> {
        if let Some(extra) = self.extra.take() {
            if extra.index == index {
                self.length -= 1;
                return Ok(extra);
            } else {
                self.extra = Some(extra);
            }
        }
        if self.i >= self.nodes.len() {
            return Err(HypercoreError::InvalidOperation {
                context: format!("Expected node {index}, got (nil)"),
            });
        }
        let node = self.nodes[self.i].clone();
        self.i += 1;
        if node.index != index {
            return Err(HypercoreError::InvalidOperation {
                context: format!("Expected node {index}, got node {}", node.index),
            });
        }
        self.length -= 1;
        Ok(node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Manifest, generate_signing_key};

    /// An upgrade from a peer, with no nodes or signature, of `length` blocks from `start`.
    fn upgrade_of(start: u64, length: u64) -> DataUpgrade {
        DataUpgrade {
            start,
            length,
            nodes: vec![],
            additional_nodes: vec![],
            signature: vec![],
        }
    }

    /// A peer's upgrade past the most a core can have is refused before its start and length are
    /// added, doubled or given to flat-tree, each of which used to overflow: a panic in debug
    /// builds, and a wrong tree index in release builds, all before the signature is checked.
    #[test]
    fn an_upgrade_past_the_most_a_core_can_have_is_refused_without_overflowing() {
        let tree = tree_with_committed_blocks(0);
        let over_the_ceiling = [
            (0, u64::MAX),            // the sum overflows
            (u64::MAX, 1),            // the sum overflows
            (0, 1 << 63),             // the sum fits, doubling it overflows
            (0, (1 << 63) - 1),       // doubling fits, flat-tree's iterator overflows
            (1, MAX_CORE_LENGTH),     // one past the ceiling
            (0, MAX_CORE_LENGTH + 1), // one past the ceiling
        ];
        for (start, length) in over_the_ceiling {
            let upgrade = upgrade_of(start, length);
            let mut changeset = tree.changeset();
            let result = verify_upgrade(0, &upgrade, None, None, &mut changeset);
            let Err(HypercoreError::InvalidOperation { context }) = result else {
                panic!("{start} + {length}: expected the ceiling's error, got {result:?}");
            };
            assert!(context.contains("the most a core can have"), "{context}");
        }

        // Up to the ceiling, it is refused for what it lacks, not for its length.
        let upgrade = upgrade_of(0, MAX_CORE_LENGTH);
        let result = verify_upgrade(0, &upgrade, None, None, &mut tree.changeset());
        let error = result.expect_err("an upgrade with no nodes is not valid");
        assert!(
            !error.to_string().contains("the most a core can have"),
            "{error}"
        );
    }

    /// A tree of `block_count` one-byte blocks, all committed but none flushed.
    fn tree_with_committed_blocks(block_count: u8) -> MerkleTree {
        let header_tree = HeaderTree::new();
        let Either::Right(mut tree) = MerkleTree::open(
            &header_tree,
            Some(&[]),
            #[cfg(feature = "cache")]
            &None,
        )
        .unwrap() else {
            panic!("opening an empty tree needs nothing from storage");
        };
        let mut changeset = tree.changeset();
        for block in 0..block_count {
            changeset.append(&[block]);
        }
        let signing_key = generate_signing_key();
        let public_key = signing_key.verifying_key().to_bytes();
        let verifier = Verifier::new(&public_key, &Manifest::compat_signer(public_key)).unwrap();
        changeset.hash_and_sign(&verifier, &signing_key).unwrap();
        tree.commit(changeset).unwrap();
        tree
    }

    /// Between `flush` and its write landing, the flushed nodes are not in storage yet, so the
    /// tree must still answer from memory. It used to drop them at `flush`, and a proof built
    /// in that window failed reading past the end of the tree file.
    #[test]
    fn flushed_nodes_stay_readable_until_their_write_lands() {
        // With 3 blocks the roots are nodes 1 and 4, so block 0's range needs node 0, which
        // only `unflushed` (or storage) has.
        let mut tree = tree_with_committed_blocks(3);
        let flush = tree.flush();
        assert!(
            !flush.infos.is_empty(),
            "precondition: there were nodes to flush"
        );

        assert!(
            matches!(tree.byte_range(0, None).unwrap(), Either::Right(_)),
            "node 0 should be read from memory while its write is in flight"
        );

        flush.written.store(true, Ordering::Release);
        tree.flush();
        assert!(
            matches!(tree.byte_range(0, None).unwrap(), Either::Left(_)),
            "once written, node 0 should be read from storage"
        );
    }

    /// Committing a truncation drops the unflushed nodes past the new length, blanks the
    /// parents that spanned the cut, and keeps the rest, as JS's `commitTruncation` does. Only
    /// replaying an oplog that JS hypercore wrote with a truncation in it reaches
    /// `commit_truncation` today.
    #[test]
    fn committing_a_truncation_drops_only_the_unflushed_nodes_past_the_new_length() {
        // 4 blocks: leaves 0, 2, 4, 6 and parents 1, 5, 3, all unflushed.
        let mut tree = tree_with_committed_blocks(4);
        let mut unflushed_before: Vec<u64> = tree.unflushed.keys().collect();
        unflushed_before.sort();
        assert_eq!(
            unflushed_before,
            vec![0, 1, 2, 3, 4, 5, 6],
            "precondition: every node of the 4 blocks is unflushed"
        );

        let Either::Right(changeset) = tree.truncate(3, tree.fork + 1, None).unwrap() else {
            panic!("the new roots, nodes 1 and 4, are unflushed, so truncating needs no storage");
        };
        tree.commit(changeset).unwrap();

        // Length 3 keeps flat-tree indices below 6, so leaf 6 (block 3) is gone. Nodes 5
        // (blocks 2 and 3) and 3 (blocks 0 to 3) spanned the cut, so they are blanked.
        let mut unflushed_after: Vec<u64> = tree.unflushed.keys().collect();
        unflushed_after.sort();
        assert_eq!(unflushed_after, vec![0, 1, 2, 3, 4, 5]);
        let mut blanked: Vec<u64> = tree
            .unflushed
            .iter()
            .filter(|(_, node)| node.blank)
            .map(|(index, _)| index)
            .collect();
        blanked.sort();
        assert_eq!(blanked, vec![3, 5]);
        assert_eq!(tree.length, 3);
    }
}
