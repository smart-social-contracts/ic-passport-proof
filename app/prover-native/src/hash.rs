//! Poseidon2 as the circuits compute it, for what the app must compute outside a circuit: hashes of field
//! elements and its own path in the registry's document tree. Field elements are 32-byte big-endian words.
//! The Python reference is crypto-py/ipp_crypto (poseidon2.py, merkle.py).
use acvm::{AcirField, FieldElement};
use bn254_blackbox_solver::poseidon2_permutation;

const WORD_BYTES: usize = 32;
const RATE: usize = 3;

/// `Poseidon2::hash(inputs, inputs.len())` of the Noir library the circuits use (noir-lang/poseidon).
pub fn poseidon2_hash(inputs: &[u8]) -> Result<Vec<u8>, String> {
    Ok(hash(&fields(inputs)?).to_be_bytes())
}

/// The sibling of leaf `index` at every level, bottom-up, in the tree of the given depth that holds `leaves`
/// from index 0 and empty leaves (zero) after them: `ipp_crypto.merkle.path`, the `hash_path` of the circuits.
pub fn merkle_path(leaves: &[u8], index: usize, depth: usize) -> Result<Vec<u8>, String> {
    let mut level = fields(leaves)?;
    if depth >= usize::BITS as usize || index >= level.len() || level.len() > 1 << depth {
        return Err("no such leaf".into());
    }
    let mut index = index;
    // The root of an empty subtree of the current height.
    let mut empty = FieldElement::zero();
    let mut siblings = Vec::with_capacity(depth * WORD_BYTES);
    for _ in 0..depth {
        let sibling = level.get(index ^ 1).copied().unwrap_or(empty);
        siblings.extend(sibling.to_be_bytes());
        if level.len() % 2 == 1 {
            level.push(empty);
        }
        level = level.chunks_exact(2).map(|pair| hash(pair)).collect();
        empty = hash(&[empty, empty]);
        index >>= 1;
    }
    Ok(siblings)
}

/// A sponge of rate 3 and capacity 1. The capacity starts at length * 2^64, so the length is part of the hash.
fn hash(inputs: &[FieldElement]) -> FieldElement {
    let permute = |state: [FieldElement; 4]| -> [FieldElement; 4] {
        let permuted = poseidon2_permutation(&state).expect("a state of four elements");
        permuted.try_into().expect("a state of four elements")
    };
    let length = FieldElement::from((inputs.len() as u128) << 64);
    let mut state = [
        FieldElement::zero(),
        FieldElement::zero(),
        FieldElement::zero(),
        length,
    ];
    for block in inputs.chunks(RATE) {
        for (slot, input) in state.iter_mut().zip(block) {
            *slot += *input;
        }
        state = permute(state);
    }
    // An empty message has no block, and is permuted once all the same.
    if inputs.is_empty() {
        state = permute(state);
    }
    state[0]
}

/// The field elements in a byte string. A word that is not below the field modulus is refused, not reduced.
fn fields(words: &[u8]) -> Result<Vec<FieldElement>, String> {
    if words.len() % WORD_BYTES != 0 {
        return Err(format!(
            "{} bytes are not a list of 32-byte field elements",
            words.len()
        ));
    }
    words
        .chunks_exact(WORD_BYTES)
        .map(|word| {
            let field = FieldElement::from_be_bytes_reduce(word);
            if field.to_be_bytes() == word {
                Ok(field)
            } else {
                Err("a word is not a BN254 field element".to_string())
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `nargo execute` computed for circuits/vectors: crypto-py/tests/vectors/noir.json.
    fn noir_vectors() -> serde_json::Value {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../crypto-py/tests/vectors/noir.json"
        );
        serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap()
    }

    /// One hex value, or a list of them, as 32-byte words.
    fn words(value: &serde_json::Value) -> Vec<u8> {
        let word = |hex: &serde_json::Value| {
            FieldElement::from_hex(hex.as_str().unwrap())
                .unwrap()
                .to_be_bytes()
        };
        match value.as_array() {
            Some(list) => list.iter().flat_map(word).collect(),
            None => word(value),
        }
    }

    /// `compute_merkle_root` of the circuits: the root a leaf, its index and its path lead to.
    fn root_from_path(leaf: &[u8], index: u64, path: &[u8]) -> Vec<u8> {
        path.chunks_exact(WORD_BYTES)
            .enumerate()
            .fold(leaf.to_vec(), |node, (height, sibling)| {
                let pair = if (index >> height) & 1 == 1 {
                    [sibling, &node[..]]
                } else {
                    [&node[..], sibling]
                };
                poseidon2_hash(&pair.concat()).unwrap()
            })
    }

    #[test]
    fn poseidon2_hash_is_noirs_for_every_length() {
        let vectors = noir_vectors();
        let inputs = words(&vectors["inputs"]["fields"]);
        let expected = vectors["outputs"]["hash_by_length"].as_array().unwrap();
        assert_eq!(expected.len(), 11);
        for (length, hash) in expected.iter().enumerate() {
            assert_eq!(
                poseidon2_hash(&inputs[..length * WORD_BYTES]).unwrap(),
                words(hash),
                "length {length}"
            );
        }
    }

    #[test]
    fn a_tree_node_is_noirs() {
        let vectors = noir_vectors();
        let index = |name: &str| {
            u64::from_str_radix(&vectors["inputs"][name].as_str().unwrap()[2..], 16).unwrap()
        };
        let leaves = words(&vectors["inputs"]["fields"]);
        for (leaf, depth) in [(0, "24"), (1, "16")] {
            let leaf = &leaves[leaf * WORD_BYTES..][..WORD_BYTES];
            let path = words(&vectors["inputs"][format!("path_{depth}")]);
            let root = root_from_path(leaf, index(&format!("index_{depth}")), &path);
            assert_eq!(root, words(&vectors["outputs"][format!("root_{depth}")]));
        }
    }

    #[test]
    fn every_path_leads_to_the_root_of_the_whole_tree() {
        let leaves = words(&noir_vectors()["inputs"]["fields"]);
        for count in 1..=10 {
            let leaves = &leaves[..count * WORD_BYTES];
            // The root, the plain way: fill the 16 leaves of a tree of depth 4 and hash level by level.
            let mut level = [leaves, &vec![0; (16 - count) * WORD_BYTES]].concat();
            while level.len() > WORD_BYTES {
                level = level
                    .chunks_exact(2 * WORD_BYTES)
                    .flat_map(|pair| poseidon2_hash(pair).unwrap())
                    .collect();
            }
            for index in 0..count {
                let path = merkle_path(leaves, index, 4).unwrap();
                assert_eq!(path.len(), 4 * WORD_BYTES);
                let leaf = &leaves[index * WORD_BYTES..][..WORD_BYTES];
                assert_eq!(
                    root_from_path(leaf, index as u64, &path),
                    level,
                    "leaf {index} of {count}"
                );
            }
        }
        assert_eq!(merkle_path(&leaves, 9, 24).unwrap().len(), 24 * WORD_BYTES);
    }

    #[test]
    fn refuses_what_is_not_a_leaf_or_a_field_element() {
        let leaves = words(&noir_vectors()["inputs"]["fields"]);
        assert!(merkle_path(&leaves, 10, 24).is_err());
        assert!(merkle_path(&leaves, 0, 3).is_err());
        assert!(merkle_path(&leaves[..40], 0, 24).is_err());
        assert!(poseidon2_hash(&[0xff; 32]).is_err());
    }
}
