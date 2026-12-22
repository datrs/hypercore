use std::fmt::{self, Debug};

use hypercore_schema::{
    DataBlock, DataHash, DataSeek, DataUpgrade, Hash, Node, Proof, RequestBlock, RequestSeek,
    RequestUpgrade,
};
use hypercore_storage::CoreStorage;

use crate::{
    common::{HypercoreError, ValuelessProof},
    crypto::Verifier,
    storage::node_from_row,
};

use super::MerkleTreeChangeset;

/// Merkle tree. Its roots are in memory, and its other nodes are read from storage.
/// See https://github.com/hypercore-protocol/hypercore/blob/master/lib/merkle-tree.js
pub(crate) struct MerkleTree {
    pub(crate) roots: Vec<Node>,
    pub(crate) length: u64,
    pub(crate) byte_length: u64,
    pub(crate) fork: u64,
    pub(crate) signature: Option<Box<[u8]>>,
    stored_core: CoreStorage,
}

impl Debug for MerkleTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MerkleTree")
            .field("length", &self.length)
            .field("byte_length", &self.byte_length)
            .field("fork", &self.fork)
            .finish_non_exhaustive()
    }
}

impl MerkleTree {
    /// Opens the stored tree, which is empty for a new core.
    pub(crate) fn open(stored_core: CoreStorage) -> Result<Self, HypercoreError> {
        let head = stored_core.get_head()?.unwrap_or_default();
        let mut roots = Vec::new();
        for index in get_root_indices(head.length) {
            let root = stored_core.get_tree_node(index)?.ok_or_else(|| {
                HypercoreError::CorruptStorage {
                    context: format!("Tree root {index} is missing"),
                }
            })?;
            roots.push(node_from_row(&root));
        }
        Ok(Self {
            byte_length: roots.iter().map(|root| root.length).sum(),
            roots,
            length: head.length,
            fork: head.fork,
            signature: head.signature.map(|signature| signature[..].into()),
            stored_core,
        })
    }

    /// Initialize a changeset for this tree.
    /// This is called batch() in Javascript, see:
    /// https://github.com/hypercore-protocol/hypercore/blob/master/lib/merkle-tree.js
    pub(crate) fn changeset(&self) -> MerkleTreeChangeset {
        MerkleTreeChangeset::new(self.length, self.byte_length, self.fork, self.roots.clone())
    }

    /// Commit a changeset of this tree, whose nodes and head have been stored.
    pub(crate) fn commit(&mut self, changeset: MerkleTreeChangeset) {
        if changeset.upgraded {
            self.roots = changeset.roots;
            self.length = changeset.length;
            self.byte_length = changeset.byte_length;
            self.fork = changeset.fork;
            self.signature = changeset.signature;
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
    ) -> Result<ValuelessProof, HypercoreError> {
        let head = 2 * self.length;
        let (from, to) = if let Some(upgrade) = upgrade {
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

            untrusted_sub_tree = upgrade.is_none_or(|upgrade| indexed.last_index < upgrade.start);

            if untrusted_sub_tree {
                sub_tree = nodes_to_root(indexed.index, indexed.nodes, to)?;
                let seek_root = match seek {
                    Some(seek) => self.seek_untrusted_tree(sub_tree, seek.bytes)?,
                    None => head,
                };
                self.block_and_seek_proof(
                    Some(indexed),
                    seek.is_some(),
                    seek_root,
                    sub_tree,
                    &mut p,
                )?;
            } else if upgrade.is_some() {
                sub_tree = indexed.index;
            }
        }
        if !untrusted_sub_tree && let Some(seek) = seek {
            sub_tree = self.seek_from_head(to, seek.bytes)?;
        }

        if upgrade.is_some() {
            self.upgrade_proof(indexed.as_ref(), seek.is_some(), from, to, sub_tree, &mut p)?;
            if head > to {
                self.additional_upgrade_proof(to, head, &mut p)?;
            }
        }

        let (data_block, data_hash): (Option<DataHash>, Option<DataHash>) =
            if let Some(block) = block {
                (
                    Some(DataHash {
                        index: block.index,
                        nodes: p.nodes.expect("nodes need to be present"),
                    }),
                    None,
                )
            } else if let Some(hash) = hash {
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

        let data_seek = seek.and_then(|seek| {
            p.seek.map(|p_seek| DataSeek {
                bytes: seek.bytes,
                nodes: p_seek,
            })
        });

        let data_upgrade = upgrade.map(|upgrade| DataUpgrade {
            start: upgrade.start,
            length: upgrade.length,
            nodes: p.upgrade.expect("nodes need to be set"),
            additional_nodes: p.additional_upgrade.unwrap_or_default(),
            // A core holding only its prologue has none, and JS sends it as empty too.
            signature: (self.signature.as_deref())
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
        });

        Ok(ValuelessProof {
            fork: self.fork,
            block: data_block,
            hash: data_hash,
            seek: data_seek,
            upgrade: data_upgrade,
        })
    }

    /// Verifies a proof received from a peer.
    pub(crate) fn verify_proof(
        &self,
        proof: &Proof,
        verifier: Option<&Verifier>,
    ) -> Result<MerkleTreeChangeset, HypercoreError> {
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
            let verified_block_root_node = self.required_node(unverified_block_root_node.index)?;
            if verified_block_root_node.hash != unverified_block_root_node.hash {
                return Err(HypercoreError::InvalidChecksum {
                    context: format!(
                        "Invalid checksum at node {}",
                        unverified_block_root_node.index
                    ),
                });
            }
        }
        Ok(changeset)
    }

    /// How many nodes are missing from the node at `index` up to the first one that is stored.
    pub(crate) fn missing_nodes(&self, index: u64) -> Result<u64, HypercoreError> {
        let head = 2 * self.length;
        let mut iter = flat_tree::Iterator::new(index);
        let iter_right_span = iter.index() + iter.factor() / 2 - 1;

        // If the index is not in the current tree, we do not know how many missing nodes there are...
        if iter_right_span >= head {
            return Ok(0);
        }

        let mut count: u64 = 0;
        while !iter.contains(head) && self.optional_node(iter.index())?.is_none() {
            count += 1;
            iter.parent();
        }
        Ok(count)
    }

    /// Where the data under the node at tree `index` starts, in bytes.
    fn byte_offset(&self, index: u64) -> Result<u64, HypercoreError> {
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
            while iter.index() != index {
                if index < iter.index() {
                    iter.left_child();
                } else {
                    offset += self.required_node(iter.left_child())?.length;
                    iter.sibling();
                }
            }
            return Ok(offset);
        }

        Err(HypercoreError::BadArgument {
            context: format!("Could not calculate byte offset for index {index}"),
        })
    }

    fn required_node(&self, index: u64) -> Result<Node, HypercoreError> {
        self.optional_node(index)?
            .ok_or_else(|| HypercoreError::InvalidOperation {
                context: format!("Tree node {index} is required but not stored"),
            })
    }

    fn optional_node(&self, index: u64) -> Result<Option<Node>, HypercoreError> {
        let row = self.stored_core.get_tree_node(index)?;
        Ok(row.as_ref().map(node_from_row))
    }

    fn seek_from_head(&self, head: u64, bytes: u64) -> Result<u64, HypercoreError> {
        let mut roots = vec![];
        flat_tree::full_roots(head, &mut roots);
        let mut bytes = bytes;

        for root in roots {
            let node = self.required_node(root)?;
            if bytes == node.length {
                return Ok(root);
            }
            if bytes > node.length {
                bytes -= node.length;
                continue;
            }
            return self.seek_trusted_tree(root, bytes);
        }
        Ok(head)
    }

    /// Trust that bytes are within the root tree and find the block at bytes.
    fn seek_trusted_tree(&self, root: u64, bytes: u64) -> Result<u64, HypercoreError> {
        if bytes == 0 {
            return Ok(root);
        }
        let mut iter = flat_tree::Iterator::new(root);
        let mut bytes = bytes;
        while iter.index() & 1 != 0 {
            let Some(node) = self.optional_node(iter.left_child())? else {
                iter.parent();
                return Ok(iter.index());
            };
            if node.length == bytes {
                return Ok(iter.index());
            }
            if node.length > bytes {
                continue;
            }
            bytes -= node.length;
            iter.sibling();
        }
        Ok(iter.index())
    }

    /// Try to find the block at bytes without trusting that it *is* within the root passed.
    fn seek_untrusted_tree(&self, root: u64, bytes: u64) -> Result<u64, HypercoreError> {
        let offset = self.byte_offset(root)?;
        if offset > bytes {
            return Err(HypercoreError::InvalidOperation {
                context: "Invalid seek, wrong offset".to_string(),
            });
        }
        if offset == bytes {
            return Ok(root);
        }
        let bytes = bytes - offset;
        if self.required_node(root)?.length <= bytes {
            return Err(HypercoreError::InvalidOperation {
                context: "Invalid seek, wrong length".to_string(),
            });
        }
        self.seek_trusted_tree(root, bytes)
    }

    fn block_and_seek_proof(
        &self,
        indexed: Option<&NormalizedIndexed>,
        is_seek: bool,
        seek_root: u64,
        root: u64,
        p: &mut LocalProof,
    ) -> Result<(), HypercoreError> {
        let Some(indexed) = indexed else {
            return self.seek_proof(seek_root, root, p);
        };
        let mut iter = flat_tree::Iterator::new(indexed.index);
        let mut p_nodes: Vec<Node> = Vec::new();

        if !indexed.value {
            p_nodes.push(self.required_node(iter.index())?);
        }
        while iter.index() != root {
            iter.sibling();
            if is_seek && iter.contains(seek_root) && iter.index() != seek_root {
                self.seek_proof(seek_root, iter.index(), p)?;
            } else {
                p_nodes.push(self.required_node(iter.index())?);
            }
            iter.parent();
        }
        p.nodes = Some(p_nodes);
        Ok(())
    }

    fn seek_proof(
        &self,
        seek_root: u64,
        root: u64,
        p: &mut LocalProof,
    ) -> Result<(), HypercoreError> {
        let mut iter = flat_tree::Iterator::new(seek_root);
        let mut seek_nodes = vec![self.required_node(iter.index())?];
        while iter.index() != root {
            seek_nodes.push(self.required_node(iter.sibling())?);
            iter.parent();
        }
        p.seek = Some(seek_nodes);
        Ok(())
    }

    fn upgrade_proof(
        &self,
        indexed: Option<&NormalizedIndexed>,
        is_seek: bool,
        from: u64,
        to: u64,
        sub_tree: u64,
        p: &mut LocalProof,
    ) -> Result<(), HypercoreError> {
        let mut upgrade: Vec<Node> = Vec::new();
        let mut has_upgrade = from == 0;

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
                            self.block_and_seek_proof(indexed, is_seek, sub_tree, iter.index(), p)?;
                        } else {
                            upgrade.push(self.required_node(iter.index())?);
                        }
                    }
                    iter.parent();
                }

                iter.next_tree();
                has_full_root = iter.full_root(to);
                continue;
            }

            has_upgrade = true;

            // if the subtree included is a child of this tree, include that one
            // instead of a dup node
            if p.nodes.is_none() && p.seek.is_none() && iter.contains(sub_tree) {
                self.block_and_seek_proof(indexed, is_seek, sub_tree, iter.index(), p)?;
            } else {
                upgrade.push(self.required_node(iter.index())?);
            }
            iter.next_tree();
            has_full_root = iter.full_root(to);
        }

        if has_upgrade {
            p.upgrade = Some(upgrade);
        }
        Ok(())
    }

    fn additional_upgrade_proof(
        &self,
        from: u64,
        to: u64,
        p: &mut LocalProof,
    ) -> Result<(), HypercoreError> {
        let mut additional_upgrade: Vec<Node> = Vec::new();
        let mut has_additional_upgrade = from == 0;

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
                        additional_upgrade.push(self.required_node(iter.index())?);
                    }
                    iter.parent();
                }

                iter.next_tree();
                has_full_root = iter.full_root(to);
                continue;
            }

            has_additional_upgrade = true;
            additional_upgrade.push(self.required_node(iter.index())?);
            iter.next_tree();
            has_full_root = iter.full_root(to);
        }

        if has_additional_upgrade {
            p.additional_upgrade = Some(additional_upgrade);
        }
        Ok(())
    }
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
    let prologue = verifier.and_then(Verifier::prologue);
    // The prologue's hash says nothing about part of its tree, so a peer must send all of it.
    if let Some(prologue) = prologue
        && upgrade.start < prologue.length
        && (upgrade.start != 0 || upgrade.length < prologue.length)
    {
        return Err(HypercoreError::InvalidOperation {
            context: format!(
                "An upgrade of blocks {}..{} does not cover the prologue of {}",
                upgrade.start,
                upgrade.start + upgrade.length,
                prologue.length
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
    let to: u64 = 2 * (upgrade.start + upgrade.length);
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
                    context: format!("Unexpected node: {}", node.index),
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

fn get_root_indices(length: u64) -> Vec<u64> {
    let mut roots = vec![];
    flat_tree::full_roots(length * 2, &mut roots);
    roots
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
