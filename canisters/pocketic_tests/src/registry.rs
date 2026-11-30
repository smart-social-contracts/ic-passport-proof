//! Candid types of the registry canister (canisters/registry/registry.did) and a test setup around it.
#![allow(non_camel_case_types)]
use candid::{encode_one, CandidType, Deserialize, Principal};
use serde_bytes::ByteBuf;

use crate::{protocol::*, wasm, Env};

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct InitArgs {
    pub test_mode: bool,
    /// The principals allowed to create requests. Empty: a closed registry.
    pub requesters: Vec<Principal>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct RequestSpec {
    pub scope: String,
    pub mask: u8,
    pub min_age: u8,
    pub expires_at_ns: u64,
    pub return_url: Option<String>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum RequestStatus {
    Open,
    Verifying,
    Verified,
    Superseded,
    Expired,
    Failed,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequestInfo {
    pub request_id: u64,
    pub registry: Principal,
    pub requester: Principal,
    pub scope: String,
    pub scope_id: ByteBuf,
    pub mask: u8,
    pub min_age: u8,
    pub expires_at_ns: u64,
    pub created_at_ns: u64,
    pub nonce: ByteBuf,
    pub query_hash: ByteBuf,
    pub binding: ByteBuf,
    pub aa_challenge: ByteBuf,
    pub status: RequestStatus,
    pub attempts: u32,
    pub max_attempts: u32,
    pub environment: String,
    pub return_url: Option<String>,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChipAuth {
    none_unsupported,
    aa_fresh,
    aa_skipped,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct Proof {
    pub circuit_id: String,
    pub proof: ByteBuf,
    pub public_inputs: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub request_id: u64,
    pub nullifier: ByteBuf,
    pub nationality: Option<String>,
    pub age_over: Option<u8>,
    pub expiry_checked: bool,
    pub chip_auth: ChipAuth,
    pub verified_at_ns: u64,
    pub environment: String,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequestResult {
    pub request_id: u64,
    pub status: RequestStatus,
    pub verified: Option<Verified>,
    pub superseded_by: Option<u64>,
    pub environment: String,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LeafInfo {
    pub index: u64,
    pub root: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TreeInfo {
    pub size: u64,
    pub root: ByteBuf,
    pub recent_roots: Vec<ByteBuf>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub seq: u64,
    pub at: u64,
    pub by: Principal,
    pub kind: String,
    pub summary: String,
    pub proposal_sha256: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CscaEntry {
    pub index: u64,
    pub leaf: ByteBuf,
    pub country: String,
    pub not_after: u64,
    pub fingerprint: ByteBuf,
    pub public_key: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TrustAnchor {
    pub cert_sha256: ByteBuf,
    pub country: String,
    pub issuing_states: Vec<String>,
    pub source: String,
    pub not_after: u64,
    pub added_at_ns: u64,
    pub proposal_id: u64,
    pub der: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProposalInfo {
    pub id: u64,
    pub status: String,
    pub sha256: ByteBuf,
    pub by: Principal,
    pub at: u64,
    pub summary: String,
    pub applied_at: Option<u64>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub version: String,
    pub environment: String,
    pub test_mode: bool,
    pub verifier: Principal,
    pub crypto_impl: String,
    pub documents: u64,
    pub trust_anchors: u64,
    pub max_attempts: u32,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Metric {
    pub method: String,
    pub calls: u64,
    pub last_instructions: u64,
    pub max_instructions: u64,
}

pub type ApiResult<T> = Result<T, String>;

pub fn fixture(name: &str) -> String {
    let p = crate::repo_root().join("canisters/registry/tests/fixtures").join(name);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

pub fn vectors() -> serde_json::Value {
    serde_json::from_str(&fixture("pocketic-vectors.json")).unwrap()
}

pub fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// A registry and the one principal it allows to ask. In test mode it is the build with the mock verifier, so the
/// tests can make "proofs" for any public inputs. That build refuses to run outside test mode, so a production-mode
/// registry is the real canister (its tests need no proof).
pub struct Reg {
    pub env: Env,
    pub id: Principal,
    /// The canister that verifies the proofs: the registry itself.
    pub verifier: Principal,
    pub requester: Principal,
}

impl Reg {
    pub fn new(test_mode: bool) -> Self {
        Self::install(test_mode, vec![crate::principal("ipp-test-requester")])
    }

    /// Installed with an empty requester list, as an operator who passes none would.
    pub fn closed(test_mode: bool) -> Self {
        Self::install(test_mode, vec![])
    }

    fn install(test_mode: bool, requesters: Vec<Principal>) -> Self {
        let env = Env::new();
        let arg = encode_one(InitArgs { test_mode, requesters }).unwrap();
        let id = env.install(wasm(if test_mode { "IPP_REGISTRY_MOCK_WASM" } else { "IPP_REGISTRY_WASM" }), arg);
        Reg { env, id, verifier: id, requester: crate::principal("ipp-test-requester") }
    }

    // A call the registry will refuse may be turned away at the door (inspect_message), which is a reject of the
    // ingress message, or by the method, which answers Err. Both are a refusal with the reason in the text, and the
    // helpers below fold them into Err, so the tests state what the API promises, not how a build reaches it.

    pub fn propose(&self, sender: Principal, text: &str) -> ApiResult<u64> {
        self.env.update(self.id, sender, "propose_update", (text.to_string(),)).unwrap_or_else(Err)
    }

    pub fn apply(&self, sender: Principal, pid: u64) -> ApiResult<LogEntry> {
        self.env.update(self.id, sender, "apply_update", (pid,)).unwrap_or_else(Err)
    }

    pub fn add_anchor(&self, fixture_name: &str) -> LogEntry {
        let pid = self.propose(self.env.controller, &fixture(fixture_name)).unwrap();
        self.apply(self.env.controller, pid).unwrap()
    }

    pub fn csca_root(&self) -> Vec<u8> {
        let r: ByteBuf = self.env.query(self.id, Principal::anonymous(), "csca_root", ());
        r.to_vec()
    }

    pub fn tree(&self) -> TreeInfo {
        self.env.query(self.id, Principal::anonymous(), "document_tree", ())
    }

    pub fn create(&self, scope: &str, mask: u8, min_age: u8, ttl_secs: u64) -> ApiResult<u64> {
        self.create_as(self.requester, scope, mask, min_age, ttl_secs)
    }

    pub fn create_as(&self, who: Principal, scope: &str, mask: u8, min_age: u8, ttl_secs: u64) -> ApiResult<u64> {
        let spec = RequestSpec {
            scope: scope.into(),
            mask,
            min_age,
            expires_at_ns: self.env.now_ns() + ttl_secs * 1_000_000_000,
            return_url: None,
        };
        self.env.update(self.id, who, "create_request", (spec,)).unwrap_or_else(Err)
    }

    pub fn info(&self, rid: u64) -> RequestInfo {
        let i: Option<RequestInfo> = self.env.query(self.id, Principal::anonymous(), "request_info", (rid,));
        i.expect("request exists")
    }

    pub fn result(&self, who: Principal, rid: u64) -> Option<RequestResult> {
        self.env.query(self.id, who, "result", (rid,))
    }

    pub fn registration(&self, leaf: [u8; 32]) -> Vec<Proof> {
        let croot: [u8; 32] = self.csca_root().try_into().unwrap();
        let c1 = word_from_seed(&format!("comm_1/{}", hexs(&leaf)));
        let c2 = word_from_seed(&format!("comm_2/{}", hexs(&leaf)));
        [
            ("reg_dsc_rsa4096_sha256", [croot, c1].concat()),
            ("reg_sod_rsa2048_sha256", [c1, c2].concat()),
            ("reg_dg_sha256", [c2, leaf].concat()),
        ]
        .into_iter()
        .map(|(cid, pis)| mock(cid, pis))
        .collect()
    }

    /// A new open request, to register a document for.
    pub fn open_request(&self) -> u64 {
        self.create("registration", 0, 0, 3600).unwrap()
    }

    /// Registers for a new request of the allowed requester, so every call has its own registrations.
    pub fn register(&self, proofs: Vec<Proof>) -> ApiResult<LeafInfo> {
        self.register_for(self.open_request(), proofs)
    }

    pub fn register_for(&self, rid: u64, proofs: Vec<Proof>) -> ApiResult<LeafInfo> {
        self.env.update(self.id, Principal::anonymous(), "register_document", (rid, proofs)).unwrap_or_else(Err)
    }

    pub fn requesters(&self) -> Vec<Principal> {
        self.env.query(self.id, Principal::anonymous(), "requesters", ())
    }

    pub fn add_requester(&self, sender: Principal, who: Principal) -> ApiResult<LogEntry> {
        self.env.update(self.id, sender, "add_requester", (who,)).unwrap_or_else(Err)
    }

    pub fn remove_requester(&self, sender: Principal, who: Principal) -> ApiResult<LogEntry> {
        self.env.update(self.id, sender, "remove_requester", (who,)).unwrap_or_else(Err)
    }

    /// Request-circuit inputs for request `rid` against the current tree root, as an honest prover would make them.
    pub fn inputs(&self, rid: u64, nullifier: [u8; 32], chip_auth: u8, nationality: Option<&str>) -> RequestInputs {
        let i = self.info(rid);
        let root: [u8; 32] = self.tree().root.to_vec().try_into().unwrap();
        RequestInputs {
            tree_root: root,
            scope_id: i.scope_id.to_vec().try_into().unwrap(),
            binding: i.binding.to_vec().try_into().unwrap(),
            current_date: yyyymmdd(self.env.now_ns()),
            mask: i.mask,
            min_age: i.min_age,
            nullifier,
            nationality: nationality.map(nationality_word).unwrap_or([0; 32]),
            chip_auth,
        }
    }

    pub fn submit(&self, rid: u64, proof: Proof) -> ApiResult<Verified> {
        self.env.update(self.id, Principal::anonymous(), "submit_proof", (rid, proof)).unwrap_or_else(Err)
    }

    /// How many proofs were verified (the `verify` row of `metrics`).
    pub fn verifier_calls(&self) -> u64 {
        let ms: Vec<Metric> = self.env.query(self.verifier, Principal::anonymous(), "metrics", ());
        ms.into_iter().find(|m| m.method == "verify").map(|m| m.calls).unwrap_or(0)
    }

    pub fn log(&self) -> Vec<LogEntry> {
        self.env.query(self.id, Principal::anonymous(), "change_log", (0u64, 1000u32))
    }

    pub fn metric(&self, method: &str) -> Metric {
        let ms: Vec<Metric> = self.env.query(self.id, Principal::anonymous(), "metrics", ());
        ms.into_iter().find(|m| m.method == method).unwrap_or_else(|| panic!("no metric for {method}"))
    }
}

/// A test-mode registry with the first synthetic trust anchor and one registered document.
pub fn ready() -> Reg {
    let r = Reg::new(true);
    r.add_anchor("synthetic-anchor-1.json");
    r.register(r.registration(word_from_seed("pocketic-leaf-0"))).unwrap();
    r
}

pub fn nul(s: &str) -> [u8; 32] {
    word_from_seed(&format!("nullifier/{s}"))
}

pub fn mock(circuit_id: &str, public_inputs: Vec<u8>) -> Proof {
    Proof {
        circuit_id: circuit_id.into(),
        proof: ByteBuf::from(mock_proof(circuit_id, &public_inputs)),
        public_inputs: ByteBuf::from(public_inputs),
    }
}

pub fn request_proof(inputs: &RequestInputs) -> Proof {
    mock("request_noaa", inputs.encode())
}

pub fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
