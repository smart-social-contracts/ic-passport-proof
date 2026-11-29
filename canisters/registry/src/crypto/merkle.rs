//! Binary Poseidon2 Merkle trees (crypto-py/ipp_crypto/merkle.py): the document tree and the CSCA tree.
//!
//! A node is `Poseidon2::hash([left, right], 2)` and an empty leaf is 0, as in `compute_merkle_root` of the circuits.
//! Leaves fill the tree from index 0.
use ark_ff::Zero;

use super::poseidon2::{field, hash, word, FieldElement, Word};

pub const DOCUMENT_TREE_DEPTH: usize = 24;
pub const CSCA_TREE_DEPTH: usize = 16;

pub fn node(left: FieldElement, right: FieldElement) -> FieldElement {
    hash(&[left, right])
}

/// Roots of the empty subtrees of height 0 (the empty leaf) to `depth`.
pub fn empty_roots(depth: usize) -> Vec<FieldElement> {
    let mut roots = vec![FieldElement::zero()];
    for height in 0..depth {
        roots.push(node(roots[height], roots[height]));
    }
    roots
}

/// An append-only tree that keeps one node per level (the frontier) instead of its leaves: `insert` and `root` cost
/// `depth` hashes each. The last slot stays empty (as in the Ethereum deposit contract): a frontier cannot describe a
/// full tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncrementalTree {
    size: u64,
    /// frontier[h] is the root of the last full subtree of height h that still waits for its right sibling
    frontier: Vec<FieldElement>,
}

impl IncrementalTree {
    pub fn new(depth: usize) -> Self {
        IncrementalTree { size: 0, frontier: vec![FieldElement::zero(); depth] }
    }

    pub fn depth(&self) -> usize {
        self.frontier.len()
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn capacity(&self) -> u64 {
        (1 << self.depth()) - 1
    }

    /// Append a leaf and return its index, or None if the tree is full.
    pub fn insert(&mut self, leaf: FieldElement) -> Option<u64> {
        if self.size == self.capacity() {
            return None;
        }
        let index = self.size;
        let mut current = leaf;
        for height in 0..self.depth() {
            if (index >> height) & 1 == 0 {
                self.frontier[height] = current;
                break;
            }
            current = node(self.frontier[height], current);
        }
        self.size += 1;
        Some(index)
    }

    pub fn root(&self) -> FieldElement {
        let empty = empty_roots(self.depth());
        let mut current = FieldElement::zero();
        for height in 0..self.depth() {
            current = if (self.size >> height) & 1 == 1 {
                node(self.frontier[height], current)
            } else {
                node(current, empty[height])
            };
        }
        current
    }

    /// depth (1 byte) || size (u64, big-endian) || the frontier as 32-byte big-endian words.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![self.depth() as u8];
        out.extend_from_slice(&self.size.to_be_bytes());
        for value in &self.frontier {
            out.extend_from_slice(&word(*value));
        }
        out
    }

    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        let depth = *data.first()? as usize;
        if data.len() != 9 + 32 * depth {
            return None;
        }
        let size = u64::from_be_bytes(data[1..9].try_into().ok()?);
        let frontier = data[9..]
            .chunks_exact(32)
            .map(|w| field(&Word::try_from(w).expect("a chunk of 32 bytes")))
            .collect::<Option<Vec<_>>>()?;
        let tree = IncrementalTree { size, frontier };
        (size <= tree.capacity()).then_some(tree)
    }
}

/// The root of the tree holding `leaves` at indices 0.. and empty leaves after them, or None if they do not fit.
pub fn root(leaves: &[FieldElement], depth: usize) -> Option<FieldElement> {
    let mut tree = IncrementalTree::new(depth);
    for leaf in leaves {
        tree.insert(*leaf)?;
    }
    Some(tree.root())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{crypto_py, hex, noir, word_of};

    fn fe(v: &serde_json::Value) -> FieldElement {
        field(&word_of(v)).expect("a field element")
    }

    #[test]
    fn empty_roots_match_crypto_py() {
        for depth in [CSCA_TREE_DEPTH, DOCUMENT_TREE_DEPTH] {
            let want: Vec<FieldElement> =
                crypto_py()["empty_roots"][depth.to_string()].as_array().unwrap().iter().map(fe).collect();
            assert_eq!(empty_roots(depth), want);
        }
    }

    #[test]
    fn the_incremental_tree_matches_crypto_py_leaf_by_leaf() {
        let v = &crypto_py()["incremental_tree"];
        let steps = v["steps"].as_array().unwrap();
        let mut tree = IncrementalTree::new(v["depth"].as_u64().unwrap() as usize);
        assert_eq!(tree.depth(), DOCUMENT_TREE_DEPTH);
        assert_eq!((word(tree.root()), tree.to_bytes()), (word_of(&steps[0]["root"]), hex(&steps[0]["frontier"])));
        let mut leaves = vec![];
        for (leaf, step) in v["leaves"].as_array().unwrap().iter().zip(&steps[1..]) {
            leaves.push(fe(leaf));
            assert_eq!(tree.insert(fe(leaf)), step["index"].as_u64());
            assert_eq!(word(tree.root()), word_of(&step["root"]));
            assert_eq!(tree.to_bytes(), hex(&step["frontier"]));
            // what is stored is read back to the same tree, and the tree of all leaves has the same root
            assert_eq!(IncrementalTree::from_bytes(&tree.to_bytes()).unwrap(), tree);
            assert_eq!(root(&leaves, DOCUMENT_TREE_DEPTH), Some(tree.root()));
        }
        assert_eq!(tree.size(), 20);
    }

    #[test]
    fn malformed_frontiers_are_refused() {
        let good = IncrementalTree::new(3).to_bytes();
        assert!(IncrementalTree::from_bytes(&good).is_some());
        assert!(IncrementalTree::from_bytes(&[]).is_none());
        assert!(IncrementalTree::from_bytes(&good[..good.len() - 1]).is_none());
        let mut too_many = good.clone();
        too_many[8] = 8; // size 8 in a tree of depth 3, which holds 7
        assert!(IncrementalTree::from_bytes(&too_many).is_none());
        let mut not_a_field = good;
        not_a_field[9..41].fill(0xff);
        assert!(IncrementalTree::from_bytes(&not_a_field).is_none());
    }

    #[test]
    fn a_full_tree_takes_no_more_leaves() {
        let mut tree = IncrementalTree::new(2);
        for i in 0..3u128 {
            assert_eq!(tree.insert(FieldElement::from(i + 1)), Some(i as u64));
        }
        assert_eq!(tree.insert(FieldElement::from(9u128)), None);
        assert_eq!(root(&[FieldElement::zero(); 4], 2), None);
    }

    /// `compute_merkle_root` of the circuits (circuits/vectors), with the path a phone would send.
    #[test]
    fn a_path_leads_to_the_root_noir_computes() {
        let v = noir();
        for (leaf, depth) in [(0, "24"), (1, "16")] {
            let index = u64::from_str_radix(v["inputs"][format!("index_{depth}")].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            let mut current = fe(&v["inputs"]["fields"][leaf]);
            for (height, sibling) in v["inputs"][format!("path_{depth}")].as_array().unwrap().iter().enumerate() {
                current = if (index >> height) & 1 == 1 { node(fe(sibling), current) } else { node(current, fe(sibling)) };
            }
            assert_eq!(word(current), word_of(&v["outputs"][format!("root_{depth}")]));
        }
    }
}
