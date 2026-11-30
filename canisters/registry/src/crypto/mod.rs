//! The encodings of protocol v1 that the registry computes, ported from crypto-py (`ipp_crypto`), which stays the
//! reference implementation: every function here is tested against values crypto-py or the circuits produced
//! (tests/vectors/crypto-py.json, crypto-py/tests/vectors/noir.json), never against its own results.
pub mod countries;
pub mod csca;
pub mod merkle;
mod noir_poseidon2;
pub mod poseidon2;
pub mod public_inputs;
pub mod request;

/// What `status` reports as the crypto implementation.
pub const IMPL: &str = "ipp_crypto in Rust: Poseidon2 of Noir 1.0.0 over arkworks' BN254, document tree depth 24, CSCA tree depth 16";
