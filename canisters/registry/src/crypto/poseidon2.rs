//! Poseidon2 over the BN254 scalar field as the circuits compute it (crypto-py/ipp_crypto/poseidon2.py).
//!
//! The field arithmetic is arkworks' (`ark_bn254::Fr`, which the proof verifier uses too). The permutation is
//! Noir's own, copied from the crate nargo executes circuits with (noir_poseidon2/). The sponge around it is
//! `Poseidon2::hash` of the Noir library noir-lang/poseidon v0.3.0, which is Noir code and has no Rust crate.
use ark_ff::{AdditiveGroup, BigInteger, PrimeField};

use super::noir_poseidon2::poseidon2_permutation;

pub type FieldElement = ark_bn254::Fr;

/// A field element as it is stored and sent: 32 bytes, big-endian, below the modulus.
pub type Word = [u8; 32];

/// The BN254 scalar field modulus r.
pub const FIELD_MODULUS: Word = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d, 0x28, 0x33, 0xe8,
    0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

const RATE: usize = 3;

/// The element a word encodes, or None if the word is not below the modulus (so two words never mean one element).
pub fn field(word: &Word) -> Option<FieldElement> {
    (*word < FIELD_MODULUS).then(|| FieldElement::from_be_bytes_mod_order(word))
}

/// The element of a big-endian integer of at most 31 bytes, which is always below the modulus.
pub fn field_from_short_bytes(bytes: &[u8]) -> FieldElement {
    assert!(bytes.len() <= 31, "more than 31 bytes may not be a field element");
    FieldElement::from_be_bytes_mod_order(bytes)
}

pub fn word(value: FieldElement) -> Word {
    value.into_bigint().to_bytes_be().try_into().expect("a field element is 32 bytes")
}

fn permute(state: [FieldElement; 4]) -> [FieldElement; 4] {
    poseidon2_permutation(&state)
}

/// `Poseidon2::hash(inputs, inputs.len())`: a sponge with rate 3 and capacity 1. The capacity starts at
/// length * 2^64, so the length is part of the hash.
pub fn hash(inputs: &[FieldElement]) -> FieldElement {
    let mut state = [FieldElement::ZERO; 4];
    state[RATE] = FieldElement::from((inputs.len() as u128) << 64);
    for block in inputs.chunks(RATE) {
        for (slot, input) in state.iter_mut().zip(block) {
            *slot += *input;
        }
        state = permute(state);
    }
    // every block was permuted as it filled; an empty message is permuted once
    if inputs.is_empty() {
        state = permute(state);
    }
    state[0]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{crypto_py, noir, word_of};

    fn fields(v: &serde_json::Value) -> Vec<FieldElement> {
        v.as_array().unwrap().iter().map(|x| field(&word_of(x)).expect("a field element")).collect()
    }

    #[test]
    fn permutation_matches_crypto_py() {
        for case in crypto_py()["poseidon2_permutation"].as_array().unwrap() {
            let state: [FieldElement; 4] = fields(&case["in"]).try_into().unwrap();
            assert_eq!(permute(state).to_vec(), fields(&case["out"]));
        }
    }

    #[test]
    fn hash_matches_crypto_py_for_every_length() {
        let cases = crypto_py()["poseidon2_hash"].as_array().unwrap().clone();
        assert!(cases.iter().any(|c| c["in"].as_array().unwrap().is_empty()), "the empty message is covered");
        for case in cases {
            assert_eq!(word(hash(&fields(&case["in"]))), word_of(&case["out"]), "{}", case["in"]);
        }
    }

    /// circuits/vectors (nargo execute): the Noir functions themselves.
    #[test]
    fn permutation_and_hash_match_noir() {
        let v = noir();
        let inputs = fields(&v["inputs"]["fields"]);
        let state: [FieldElement; 4] = inputs[..4].to_vec().try_into().unwrap();
        assert_eq!(permute(state).to_vec(), fields(&v["outputs"]["permutation"]));
        let largest = [field(&word_of(&serde_json::json!("0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000"))).unwrap(); 4];
        assert_eq!(permute(largest).to_vec(), fields(&v["outputs"]["permutation_of_largest"]));
        for (length, want) in v["outputs"]["hash_by_length"].as_array().unwrap().iter().enumerate() {
            assert_eq!(word(hash(&inputs[..length])), word_of(want), "length {length}");
        }
    }

    #[test]
    fn words_at_or_above_the_modulus_are_not_field_elements() {
        assert_eq!(FIELD_MODULUS, word_of(&crypto_py()["field_modulus"]));
        assert!(field(&FIELD_MODULUS).is_none());
        assert!(field(&[0xff; 32]).is_none());
        let mut largest = FIELD_MODULUS;
        largest[31] = 0;
        assert_eq!(word(field(&largest).unwrap()), largest);
        assert_eq!(word(field(&[0; 32]).unwrap()), [0; 32]);
    }
}
