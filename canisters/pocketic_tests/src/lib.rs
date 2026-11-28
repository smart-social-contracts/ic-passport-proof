//! Shared helpers for the PocketIC tests: locating the wasm files, a PocketIC instance with fixed time, calls that
//! also measure the cycles the callee burned, and the Candid types of both canisters.
//!
//! Wasm paths come from the environment (set by `canisters/scripts/test.sh`):
//! `IPP_VERIFIER_WASM`, `IPP_MOCK_VERIFIER_WASM`, `IPP_REGISTRY_WASM`. The PocketIC server binary is
//! `POCKET_IC_BIN` (pinned, checksummed: see `canisters/scripts/fetch-tools.sh`).
pub mod protocol;
pub mod registry;

use std::{fs, path::PathBuf, time::Duration};

use candid::{decode_one, encode_args, utils::ArgumentEncoder, CandidType, Deserialize, Principal};
use pocket_ic::{PocketIc, PocketIcBuilder};

/// 2026-11-29T12:00:00Z: tests run at a fixed time so dates and expiries are deterministic.
pub const T0_NS: u64 = 1_795_953_600_000_000_000;

pub fn wasm(var: &str) -> Vec<u8> {
    let p = std::env::var(var).unwrap_or_else(|_| panic!("{var} is not set; run canisters/scripts/test.sh"));
    fs::read(&p).unwrap_or_else(|e| panic!("cannot read {p}: {e}"))
}

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

pub fn verifier_fixture(name: &str, file: &str) -> Vec<u8> {
    let p = repo_root().join("canisters/verifier/tests/fixtures/zkverify-bb5").join(name).join(file);
    fs::read(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

pub fn principal(seed: &str) -> Principal {
    Principal::self_authenticating(seed.as_bytes())
}

pub struct Env {
    pub pic: PocketIc,
    pub controller: Principal,
}

impl Env {
    pub fn new() -> Self {
        let pic = PocketIcBuilder::new().with_application_subnet().build();
        pic.set_time(pocket_ic::Time::from_nanos_since_unix_epoch(T0_NS));
        Env { pic, controller: principal("ipp-test-controller") }
    }

    pub fn now_ns(&self) -> u64 {
        self.pic.get_time().as_nanos_since_unix_epoch()
    }

    pub fn advance(&self, d: Duration) {
        self.pic.advance_time(d);
        self.pic.tick();
    }

    /// Create a canister controlled by `self.controller`, give it cycles and install `wasm` with `arg`.
    pub fn install(&self, wasm: Vec<u8>, arg: Vec<u8>) -> Principal {
        let id = self.pic.create_canister_with_settings(Some(self.controller), None);
        self.pic.add_cycles(id, 100_000_000_000_000);
        self.pic.install_canister(id, wasm, arg, Some(self.controller));
        id
    }

    pub fn upgrade(&self, id: Principal, wasm: Vec<u8>, arg: Vec<u8>) {
        self.pic.upgrade_canister(id, wasm, arg, Some(self.controller)).expect("upgrade");
    }

    pub fn update<A: ArgumentEncoder, R: CandidType + for<'de> Deserialize<'de>>(
        &self,
        id: Principal,
        sender: Principal,
        method: &str,
        args: A,
    ) -> Result<R, String> {
        self.pic
            .update_call(id, sender, method, encode_args(args).unwrap())
            .map(|b| decode_one::<R>(&b).unwrap_or_else(|e| panic!("decode {method}: {e}")))
            .map_err(|e| format!("{:?}: {}", e.reject_code, e.reject_message))
    }

    pub fn query<A: ArgumentEncoder, R: CandidType + for<'de> Deserialize<'de>>(
        &self,
        id: Principal,
        sender: Principal,
        method: &str,
        args: A,
    ) -> R {
        let b = self
            .pic
            .query_call(id, sender, method, encode_args(args).unwrap())
            .unwrap_or_else(|e| panic!("query {method}: {}", e.reject_message));
        decode_one::<R>(&b).unwrap_or_else(|e| panic!("decode {method}: {e}"))
    }

    fn settle(&self) {
        // let pending cycle accounting (refunds of prepaid execution) settle before reading a balance
        for _ in 0..3 {
            self.pic.tick();
        }
    }

    /// An update call that also returns the cycles each of `watch` burned during it.
    pub fn update_measured<A: ArgumentEncoder, R: CandidType + for<'de> Deserialize<'de>>(
        &self,
        id: Principal,
        sender: Principal,
        method: &str,
        args: A,
        watch: &[Principal],
    ) -> (Result<R, String>, Vec<u128>) {
        self.settle();
        let before: Vec<u128> = watch.iter().map(|c| self.pic.cycle_balance(*c)).collect();
        let r = self.update(id, sender, method, args);
        self.settle();
        let used = watch.iter().zip(before).map(|(c, b)| b.saturating_sub(self.pic.cycle_balance(*c))).collect();
        (r, used)
    }
}

impl Default for Env {
    fn default() -> Self {
        Self::new()
    }
}

/// Append one measurement to `$IPP_MEASUREMENTS` (a JSON-lines file) when set, and print it.
pub fn record_measurement(v: serde_json::Value) {
    println!("MEASUREMENT {v}");
    if let Ok(p) = std::env::var("IPP_MEASUREMENTS") {
        use std::io::Write;
        let mut f = fs::OpenOptions::new().create(true).append(true).open(p).unwrap();
        writeln!(f, "{v}").unwrap();
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Verifier types (canisters/verifier/verifier.did)

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavour {
    #[serde(rename = "zk")]
    Zk,
    #[serde(rename = "plain")]
    Plain,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VkInfo {
    pub circuit_id: String,
    #[serde(with = "serde_bytes")]
    pub sha256: Vec<u8>,
    pub flavour: Flavour,
    pub log_n: u64,
    pub num_public_inputs: u64,
    pub set_at_ns: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VerifierLogEntry {
    pub seq: u64,
    pub at_ns: u64,
    pub by: Principal,
    pub kind: String,
    pub circuit_id: String,
    #[serde(with = "serde_bytes")]
    pub sha256: Vec<u8>,
    pub summary: String,
}

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifierMetrics {
    pub verify_calls: u64,
    pub verify_ok: u64,
    pub last_verify_instructions: u64,
    pub max_verify_instructions: u64,
}

pub type UnitResult = Result<(), String>;
pub type BlobResult = Result<serde_bytes::ByteBuf, String>;
