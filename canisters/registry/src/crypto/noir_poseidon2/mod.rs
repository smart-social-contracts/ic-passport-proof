//! The Poseidon2 permutation of Noir over the BN254 scalar field (t = 4, d = 5, 8 full and 56 partial rounds).
//!
//! Vendored from noir-lang/noir v1.0.0, acvm-repo/bn254_blackbox_solver/src/poseidon2.rs: the crate
//! `bn254_blackbox_solver` 1.0.0 (MIT OR Apache-2.0; see NOTICE), which nargo 1.0.0 (circuits/TOOLCHAIN) runs the
//! circuits with. The crate itself cannot be linked into a canister: through the ECDSA curves of its ACVM
//! dependencies it brings `getrandom`'s browser backend, whose wasm-bindgen imports the IC refuses, and 120 more
//! crates. So its permutation is copied here and the crate is a dev-dependency: a test holds this copy to it on a
//! thousand states, besides the vectors of the circuits and of crypto-py (../poseidon2.rs).
//!
//! Changed from the original: the field type is `ark_bn254::Fr` (acir's `FieldElement` wraps the same arkworks
//! field, one version later), the state is an array of four instead of a slice checked at run time (so there is no
//! error to return), and `zip_eq` of itertools is `zip` (both sides have four elements).
use ark_bn254::Fr;
use ark_ff::AdditiveGroup;

use constants::{Poseidon2Config, POSEIDON2_CONFIG};

mod constants;

pub fn poseidon2_permutation(inputs: &[Fr; 4]) -> [Fr; 4] {
    let poseidon = Poseidon2::new();
    poseidon.permutation(inputs)
}

struct Poseidon2<'a> {
    config: &'a Poseidon2Config,
}

impl Poseidon2<'_> {
    fn new() -> Self {
        Poseidon2 { config: &POSEIDON2_CONFIG }
    }

    fn single_box(x: Fr) -> Fr {
        let s = x * x;
        s * s * x
    }

    fn s_box(input: &mut [Fr]) {
        for i in input {
            *i = Self::single_box(*i);
        }
    }

    fn add_round_constants(&self, state: &mut [Fr], round: usize) {
        for (state_element, constant_element) in state.iter_mut().zip(self.config.round_constant[round]) {
            *state_element += constant_element;
        }
    }

    /// Algorithm is taken directly from the Poseidon2 implementation in Barretenberg crypto module.
    fn matrix_multiplication_4x4(input: &mut [Fr]) {
        assert!(input.len() == 4);
        let t0 = input[0] + input[1]; // A + B
        let t1 = input[2] + input[3]; // C + D
        let mut t2 = input[1] + input[1]; // 2B
        t2 += t1; // 2B + C + D
        let mut t3 = input[3] + input[3]; // 2D
        t3 += t0; // 2D + A + B
        let mut t4 = t1 + t1;
        t4 += t4;
        t4 += t3; // A + B + 4C + 6D
        let mut t5 = t0 + t0;
        t5 += t5;
        t5 += t2; // 4A + 6B + C + D
        let t6 = t3 + t5; // 5A + 7B + C + 3D
        let t7 = t2 + t4; // A + 3B + 5C + 7D
        input[0] = t6;
        input[1] = t5;
        input[2] = t7;
        input[3] = t4;
    }

    fn internal_m_multiplication(&self, input: &mut [Fr]) {
        let mut sum = Fr::ZERO;
        for i in input.iter() {
            sum += *i;
        }
        for (index, i) in input.iter_mut().enumerate() {
            *i = *i * self.config.internal_matrix_diagonal[index];
            *i += sum;
        }
    }

    fn permutation(&self, inputs: &[Fr; 4]) -> [Fr; 4] {
        // Read witness assignments
        let mut state = *inputs;
        // Apply 1st linear layer
        Self::matrix_multiplication_4x4(&mut state);

        // First set of external rounds
        let rf_first = self.config.rounds_f / 2;
        for r in 0..rf_first {
            self.add_round_constants(&mut state, r as usize);
            Self::s_box(&mut state);
            Self::matrix_multiplication_4x4(&mut state);
        }
        // Internal rounds
        let p_end = rf_first + self.config.rounds_p;
        for r in rf_first..p_end {
            state[0] += self.config.round_constant[r as usize][0];
            state[0] = Self::single_box(state[0]);
            self.internal_m_multiplication(&mut state);
        }

        // Remaining external rounds
        let num_rounds = self.config.rounds_f + self.config.rounds_p;
        for i in p_end..num_rounds {
            self.add_round_constants(&mut state, i as usize);
            Self::s_box(&mut state);
            Self::matrix_multiplication_4x4(&mut state);
        }
        state
    }
}

#[cfg(test)]
mod tests {
    use acir_field::AcirField;
    use ark_ff::{BigInteger, PrimeField};
    use sha2::{Digest, Sha256};

    use super::constants::field_from_hex;
    use super::*;

    fn bytes(x: Fr) -> Vec<u8> {
        x.into_bigint().to_bytes_be()
    }

    /// The crate this file was copied from, asked directly.
    fn original(state: &[Fr; 4]) -> Vec<Vec<u8>> {
        let inputs: Vec<acir_field::FieldElement> =
            state.iter().map(|x| acir_field::FieldElement::from_be_bytes_reduce(&bytes(*x))).collect();
        let outputs = bn254_blackbox_solver::poseidon2_permutation(&inputs).expect("four elements");
        outputs.into_iter().map(|x| x.to_be_bytes()).collect()
    }

    #[test]
    fn the_copy_computes_what_the_crate_computes() {
        let largest = -Fr::from(1u64);
        let mut states = vec![[Fr::ZERO; 4], [largest; 4], [Fr::from(0u64), Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)]];
        for n in 0..1000u32 {
            let element = |i: u8| Fr::from_be_bytes_mod_order(&Sha256::digest([&n.to_be_bytes()[..], &[i]].concat()));
            states.push([element(0), element(1), element(2), element(3)]);
        }
        for state in states {
            let copy: Vec<Vec<u8>> = poseidon2_permutation(&state).into_iter().map(bytes).collect();
            assert_eq!(copy, original(&state));
        }
    }

    /// The test of the original file: vectors made with an independent implementation, the `zkhash` crate v0.2.0
    /// (<https://github.com/HorizenLabs/poseidon2>) with these parameters. Two of its five cases are kept: all
    /// zeroes, and 0, 1, 2, 3 (which is also the test vector of Barretenberg's poseidon2.test.cpp).
    #[test]
    fn matches_external_reference_implementation() {
        let cases: [([&str; 4], [&str; 4]); 2] = [
            (
                [
                    "0000000000000000000000000000000000000000000000000000000000000000",
                    "0000000000000000000000000000000000000000000000000000000000000000",
                    "0000000000000000000000000000000000000000000000000000000000000000",
                    "0000000000000000000000000000000000000000000000000000000000000000",
                ],
                [
                    "18DFB8DC9B82229CFF974EFEFC8DF78B1CE96D9D844236B496785C698BC6732E",
                    "095C230D1D37A246E8D2D5A63B165FE0FADE040D442F61E25F0590E5FB76F839",
                    "0BB9545846E1AFA4FA3C97414A60A20FC4949F537A68CCECA34C5CE71E28AA59",
                    "18A4F34C9C6F99335FF7638B82AEED9018026618358873C982BBDDE265B2ED6D",
                ],
            ),
            (
                [
                    "0000000000000000000000000000000000000000000000000000000000000000",
                    "0000000000000000000000000000000000000000000000000000000000000001",
                    "0000000000000000000000000000000000000000000000000000000000000002",
                    "0000000000000000000000000000000000000000000000000000000000000003",
                ],
                [
                    "01BD538C2EE014ED5141B29E9AE240BF8DB3FE5B9A38629A9647CF8D76C01737",
                    "239B62E7DB98AA3A2A8F6A0D2FA1709E7A35959AA6C7034814D9DAA90CBAC662",
                    "04CBB44C61D928ED06808456BF758CBF0C18D1E15A7B6DBC8245FA7515D5E3CB",
                    "2E11C5CFF2A22C64D01304B778D78F6998EFF1AB73163A35603F54794C30847A",
                ],
            ),
        ];
        for (inputs, expected) in cases {
            let inputs = inputs.map(field_from_hex);
            let expected = expected.map(field_from_hex);
            assert_eq!(poseidon2_permutation(&inputs), expected, "mismatch for inputs {inputs:?}");
        }
    }

    /// The constants are the ones crypto-py has, in its order: the first four full rounds, the 56 partial rounds
    /// (their first element only: the rest is zero), the last four full rounds, the internal diagonal.
    #[test]
    fn the_constants_are_crypto_pys() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crypto-py/ipp_crypto/_poseidon2_constants.py");
        let python = std::fs::read_to_string(path).unwrap();
        let listed: Vec<Fr> = python
            .lines()
            .filter_map(|line| line.trim().strip_prefix("0x"))
            .map(|digits| field_from_hex(&format!("{:0>64}", digits.trim_end_matches(','))))
            .collect();
        let config = &*POSEIDON2_CONFIG;
        let mut ours: Vec<Fr> = config.round_constant[..4].concat();
        ours.extend(config.round_constant[4..60].iter().map(|round| round[0]));
        ours.extend(config.round_constant[60..].concat());
        ours.extend(config.internal_matrix_diagonal);
        assert_eq!(listed.len(), 16 + 56 + 16 + 4);
        assert_eq!(ours, listed);
        assert!(config.round_constant[4..60].iter().all(|round| round[1..] == [Fr::ZERO; 3]));
        assert_eq!((config.t, config.rounds_f, config.rounds_p), (4, 8, 56));
    }
}
