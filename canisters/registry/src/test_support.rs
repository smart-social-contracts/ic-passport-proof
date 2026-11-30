//! What the host tests share: the vector files, the fixtures, and a state with a clock and callers.
//!
//! - tests/vectors/crypto-py.json: written by tests/vectors/generate.py from crypto-py, the reference implementation;
//! - crypto-py/tests/vectors/noir.json: the Noir functions themselves (circuits/vectors, `nargo execute`);
//! - tests/vectors/registry-python.json: what the Python registry answered, written once before the port to Rust.
use std::path::PathBuf;

use candid::Principal;
use ic_stable_structures::DefaultMemoryImpl;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::crypto::poseidon2::Word;
use crate::rules::{self, Ctx};
use crate::state::State;
use crate::types::InitArgs;

/// 2026-11-29T12:00:00Z, the time of the vectors and of the PocketIC tests.
pub const T0: u64 = 1_795_953_600_000_000_000;

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn json(path: PathBuf) -> Value {
    serde_json::from_str(&read(path)).expect("a JSON file")
}

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn crypto_py() -> Value {
    json(crate_dir().join("tests/vectors/crypto-py.json"))
}

pub fn registry_python() -> Value {
    json(crate_dir().join("tests/vectors/registry-python.json"))
}

pub fn noir() -> Value {
    json(crate_dir().join("../../crypto-py/tests/vectors/noir.json"))
}

pub fn fixture(name: &str) -> String {
    read(crate_dir().join("tests/fixtures").join(name))
}

pub fn verifier_fixture(name: &str, file: &str) -> Vec<u8> {
    let path = crate_dir().join("tests/fixtures/zkverify-bb5").join(name).join(file);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The certificates of tests/fixtures/csca-bootstrap-part1.json, in its `add` order.
pub fn bootstrap_certificates() -> Vec<Vec<u8>> {
    let proposal: Value = serde_json::from_str(&fixture("csca-bootstrap-part1.json")).unwrap();
    proposal["add"].as_array().unwrap().iter().map(|a| crate::proposals::b64decode_strict(&a["der_b64"]).unwrap()).collect()
}

/// Bytes from plain hex.
pub fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("a hex string");
    assert!(text.len() % 2 == 0, "an odd number of hex digits");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

/// A field element from 64 hex digits, or from "0x..." with any number of digits (as the Noir vectors write it).
pub fn word_of(value: &Value) -> Word {
    let digits = value.as_str().expect("a hex string").trim_start_matches("0x");
    hex(&Value::String(format!("{digits:0>64}"))).try_into().expect("32 bytes")
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    to_hex(&Sha256::digest(bytes))
}

pub fn principal(seed: &str) -> Principal {
    Principal::self_authenticating(seed.as_bytes())
}

/// The synthetic files of tests/fixtures/files-test.manifest.json: blocks of sha256(name, counter), as
/// scripts/files-manifest makes them. twin.json is small.json under another name.
pub fn test_content(name: &str, size: usize) -> Vec<u8> {
    let name = if name == "twin.json" { "small.json" } else { name };
    let mut out: Vec<u8> = vec![];
    for counter in 0u64.. {
        if out.len() >= size {
            break;
        }
        out.extend(Sha256::digest([name.as_bytes(), &counter.to_le_bytes()].concat()));
    }
    out.truncate(size);
    out
}

/// The registry's own canister id in the tests.
pub fn canister() -> Principal {
    Principal::from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 1, 1])
}

pub fn ctx_of(caller: Principal, now: u64) -> Ctx {
    Ctx { now, canister: canister(), caller, caller_is_controller: caller == principal("controller") }
}

pub fn controller_ctx() -> Ctx {
    ctx_of(principal("controller"), T0)
}

/// The one requester a new state allows.
pub fn requester() -> Principal {
    principal("requester")
}

/// A freshly installed registry, in its own memory.
pub fn new_state(test_mode: bool) -> State {
    let mut state = State::open(DefaultMemoryImpl::default());
    rules::install(&mut state, &controller_ctx(), &InitArgs { test_mode, requesters: vec![requester()] }).unwrap();
    state
}
