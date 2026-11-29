//! TEST DOUBLE. Never deploy it: it checks no proof.
//!
//! It has the verifier's `verify(circuit_id, proof, public_inputs)` interface, so the registry's PocketIC tests can
//! drive every registry check without real circuits. A "proof" is accepted when it equals
//!   sha256("ipp/mock-proof/v1" || u32be(len(circuit_id)) || circuit_id || public_inputs),
//! so a test that changes a public input after "proving" is still caught here, as a real verifier would.
//! The proof `trap` makes the call trap (a verifier failure), to test the registry's rollback. A proof
//! `hold:<commitment>` keeps the call in flight (the mock calls itself) until `release()`: a slow verifier.
use std::cell::Cell;

use sha2::{Digest, Sha256};

thread_local! {
    static CALLS: Cell<u64> = const { Cell::new(0) };
    static RELEASED: Cell<bool> = const { Cell::new(false) };
}

pub fn mock_proof(circuit_id: &str, public_inputs: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"ipp/mock-proof/v1");
    h.update((circuit_id.len() as u32).to_be_bytes());
    h.update(circuit_id.as_bytes());
    h.update(public_inputs);
    h.finalize().to_vec()
}

#[ic_cdk::update]
async fn verify(circuit_id: String, proof: Vec<u8>, public_inputs: Vec<u8>) -> Result<(), String> {
    CALLS.with(|c| c.set(c.get() + 1));
    if proof == b"trap" {
        ic_cdk::trap("mock verifier: trap requested");
    }
    let proof = match proof.strip_prefix(b"hold:") {
        Some(rest) => {
            while !RELEASED.with(|r| r.get()) {
                let _ = ic_cdk::call::Call::bounded_wait(ic_cdk::api::canister_self(), "spin").await;
            }
            rest.to_vec()
        }
        None => proof,
    };
    if proof == mock_proof(&circuit_id, &public_inputs) {
        Ok(())
    } else {
        Err("mock verifier: proof does not match the public inputs".into())
    }
}

#[ic_cdk::update]
fn spin() {}

/// Let every held verification finish.
#[ic_cdk::update]
fn release() {
    RELEASED.with(|r| r.set(true));
}

/// How many times `verify` ran (including traps, which roll back this counter, so traps are not counted).
#[ic_cdk::query]
fn calls() -> u64 {
    CALLS.with(|c| c.get())
}

#[ic_cdk::query]
fn mock() -> String {
    "TEST DOUBLE: accepts sha256 commitments, not proofs. Never deploy.".into()
}
