use ed25519_dalek::SigningKey;

use crate::{HypercoreError, crypto::Verifier};
use hypercore_schema::{Hash, Node};

/// Changeset for a `MerkleTree`. This allows to incrementally change a `MerkleTree` in two steps:
/// first create the changes to this changeset, get out information from this to put to the oplog,
/// and the commit the changeset to the tree.
///
/// This is called "MerkleTreeBatch" in Javascript, source
/// [here](https://github.com/holepunchto/hypercore/blob/88a1a2f1ebe6e33102688225516c4e882873f710/lib/merkle-tree.js#L44).
#[derive(Debug)]
pub(crate) struct MerkleTreeChangeset {
    pub(crate) length: u64,
    pub(crate) ancestors: u64,
    pub(crate) byte_length: u64,
    pub(crate) batch_length: u64,
    pub(crate) fork: u64,
    pub(crate) roots: Vec<Node>,
    pub(crate) nodes: Vec<Node>,
    pub(crate) hash: Option<Box<[u8]>>,
    pub(crate) signature: Option<Box<[u8]>>,
    pub(crate) upgraded: bool,

    // Safeguarding values
    pub(crate) original_tree_length: u64,
    pub(crate) original_tree_fork: u64,
}

impl MerkleTreeChangeset {
    pub(crate) fn new(
        length: u64,
        byte_length: u64,
        fork: u64,
        roots: Vec<Node>,
    ) -> MerkleTreeChangeset {
        Self {
            length,
            ancestors: length,
            byte_length,
            batch_length: 0,
            fork,
            roots,
            nodes: vec![],
            hash: None,
            signature: None,
            upgraded: false,
            original_tree_length: length,
            original_tree_fork: fork,
        }
    }

    /// Whether committing this would leave the tree as it is.
    pub(crate) fn is_empty(&self) -> bool {
        !self.upgraded && self.nodes.is_empty()
    }

    pub(crate) fn append(&mut self, data: &[u8]) -> usize {
        let len = data.len();
        let head = self.length * 2;
        let mut iter = flat_tree::Iterator::new(head);
        let node = Node::new(head, Hash::data(data).as_bytes().to_vec(), len as u64);
        self.append_root(node, &mut iter);
        self.batch_length += 1;
        len
    }

    pub(crate) fn append_root(&mut self, node: Node, iter: &mut flat_tree::Iterator) {
        self.upgraded = true;
        self.length += iter.factor() / 2;
        self.byte_length += node.length;
        self.roots.push(node.clone());
        self.nodes.push(node);

        while self.roots.len() > 1 {
            let a = &self.roots[self.roots.len() - 1];
            let b = &self.roots[self.roots.len() - 2];
            if iter.sibling() != b.index {
                iter.sibling(); // unset so it always points to last root
                break;
            }

            let node = Node::new(
                iter.parent(),
                Hash::parent(a, b).as_bytes().into(),
                a.length + b.length,
            );
            let _ = &self.nodes.push(node.clone());
            let _ = &self.roots.pop();
            let _ = &self.roots.pop();
            let _ = &self.roots.push(node);
        }
    }

    /// Extends the tree to `length` blocks with the nodes it lacks for that, which `next_node` gives
    /// by index, in the order they are needed.
    pub(crate) fn grow_to(
        &mut self,
        length: u64,
        mut next_node: impl FnMut(u64) -> Result<Node, HypercoreError>,
    ) -> Result<(), HypercoreError> {
        let mut grow: bool = !self.roots.is_empty();
        let mut i: usize = 0;
        let to: u64 = 2 * length;
        let mut iter = flat_tree::Iterator::new(0);
        while iter.full_root(to) {
            if i < self.roots.len() && self.roots[i].index == iter.index() {
                i += 1;
                iter.next_tree();
                continue;
            }
            if grow {
                grow = false;
                let root_index = iter.index();
                if i < self.roots.len() {
                    iter.seek(self.roots[self.roots.len() - 1].index);
                    while iter.index() != root_index {
                        self.append_root(next_node(iter.sibling())?, &mut iter);
                    }
                    iter.next_tree();
                    continue;
                }
            }
            self.append_root(next_node(iter.index())?, &mut iter);
            iter.next_tree();
        }
        Ok(())
    }

    /// Hashes and signs the changeset
    pub(crate) fn hash_and_sign(
        &mut self,
        verifier: &Verifier,
        signing_key: &SigningKey,
    ) -> Result<(), HypercoreError> {
        self.signature = Some(verifier.sign(signing_key, self)?);
        self.hash = Some(self.hash());
        Ok(())
    }

    /// Verify a signature received from a peer and set it
    pub(crate) fn verify_and_set_signature(
        &mut self,
        signature: &[u8],
        verifier: &Verifier,
    ) -> Result<(), HypercoreError> {
        verifier.verify(signature, self)?;
        self.hash = Some(self.hash());
        self.signature = Some(signature.into());
        Ok(())
    }

    /// Calculates a hash of the current set of roots
    pub(crate) fn hash(&self) -> Box<[u8]> {
        Hash::tree(&self.roots).as_bytes().into()
    }
}
