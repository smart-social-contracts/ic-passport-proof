//! The on-device prover: turns a compiled Noir circuit and its inputs into an UltraHonk proof.
//!
//! Witness generation is the ACVM of nargo 1.0.0 (`witness`), proving is Barretenberg 5.2.1 through its C entry
//! point (`bb`). `hash` is Poseidon2 for what the app computes outside a circuit. The Android app calls all of
//! it over JNI (`java`); the host tests call the functions below directly.
mod bb;
mod hash;
mod java;
mod witness;

use std::path::Path;

pub use hash::{merkle_path, poseidon2_hash};

/// The pinned pair this library is built from. The host tests compare it with circuits/TOOLCHAIN.
pub const VERSION: &str = "bb 5.2.1 / acvm 1.0.0";

/// A proof as `bb prove -t evm` writes it: the `proof` file and the `public_inputs` file (32-byte words).
pub struct Proof {
    pub proof: Vec<u8>,
    pub public_inputs: Vec<u8>,
}

impl Proof {
    /// The form the app receives: the proof length as 4 bytes big-endian, the proof, then the public inputs.
    pub fn to_bytes(&self) -> Vec<u8> {
        let length = u32::try_from(self.proof.len()).expect("a proof is a few kilobytes");
        [&length.to_be_bytes()[..], &self.proof, &self.public_inputs].concat()
    }
}

/// Solves the circuit for the given inputs and proves it (zero-knowledge, Keccak transcript).
///
/// `circuit_json` is the file `nargo compile` writes, `inputs_json` the circuit's parameters by name, `srs_dir`
/// the directory `srs.sh` makes. `threads` is the number of threads Barretenberg may use.
pub fn prove(
    circuit_json: &[u8],
    inputs_json: &str,
    srs_dir: &Path,
    threads: u32,
) -> Result<Proof, String> {
    // The parsed program is only needed for the witness, and is dropped before Barretenberg takes its memory.
    let (bytecode, witness) = {
        let circuit = witness::Circuit::parse(circuit_json)?;
        let witness = circuit.solve(inputs_json)?;
        (circuit.bytecode, witness)
    };
    bb::run(srs_dir, Some(threads), move || {
        bb::prove(&bytecode, &witness)
    })
}

/// The circuit's verification key, as `bb write_vk -t evm` writes it.
pub fn verification_key(circuit_json: &[u8], srs_dir: &Path) -> Result<Vec<u8>, String> {
    let bytecode = witness::Circuit::parse(circuit_json)?.bytecode;
    bb::run(srs_dir, None, move || bb::verification_key(&bytecode))
}

/// The witness `nargo execute` would write for these inputs, uncompressed. For the host tests.
pub fn solve_witness(circuit_json: &[u8], inputs_json: &str) -> Result<Vec<u8>, String> {
    witness::Circuit::parse(circuit_json)?.solve(inputs_json)
}
