//! The Candid types of the interface (registry.did). The names are the ones of the .did file.
#![allow(non_camel_case_types)]
use candid::{CandidType, Deserialize, Principal};
use serde_bytes::ByteBuf;

/// A refused call: the reason, returned to the caller as `Err`.
pub type ApiResult<T> = Result<T, String>;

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
    /// Where the app offers to send the user back after an answer (return_url.rs has the rules). Not part of the
    /// binding: the proof does not depend on it.
    pub return_url: Option<String>,
}

/// `Verifying` is kept for clients written against the two-canister registry; this canister verifies within the
/// call, so no request is ever seen in that state.
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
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

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct Proof {
    pub circuit_id: String,
    pub proof: ByteBuf,
    pub public_inputs: ByteBuf,
}

/// The `chip_auth` public input (protocol section 4).
#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChipAuth {
    none_unsupported,
    aa_fresh,
    aa_skipped,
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

/// One entry of the append-only change log. `proposal_sha256` is the sha256 of the proposal text for the kinds
/// `propose` and `csca_update`, of the verification key for `set_vk` and `remove_vk`, and empty for the others.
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
pub struct CscaEntry {
    pub index: u64,
    pub leaf: ByteBuf,
    pub country: String,
    pub not_after: u64,
    pub fingerprint: ByteBuf,
    pub public_key: ByteBuf,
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

/// `verifier` is this canister's own id: proofs are verified here. The field is kept for clients written against
/// the two-canister registry.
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

/// Which UltraHonk flavour a key accepts. The same key verifies both, but only ZK proofs hide the witness, so a key
/// is registered for exactly one flavour: a misconfigured prover that sends plain proofs is refused instead of
/// leaking passport data into public proofs.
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
    pub sha256: ByteBuf,
    pub flavour: Flavour,
    pub log_n: u64,
    pub num_public_inputs: u64,
    pub set_at_ns: u64,
}

// ---- files (files.rs) --------------------------------------------------------------------------------------------

/// One file of the manifest and what of it is stored. `missing` lists the chunk indices not stored yet.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FileStatus {
    pub file_id: String,
    pub bytes: u64,
    pub sha256: ByteBuf,
    pub chunks: u32,
    pub missing: Vec<u32>,
    pub complete: bool,
}

// The types of the HTTP gateway protocol (docs.internetcomputer.org, "HTTP Gateway Protocol Specification"). The
// gateway takes the streaming token as an opaque value and hands it back to the callback, so its type is ours.

pub type HeaderField = (String, String);

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<HeaderField>,
    pub body: ByteBuf,
    pub certificate_version: Option<u16>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct HttpResponse {
    pub status_code: u16,
    pub headers: Vec<HeaderField>,
    pub body: ByteBuf,
    pub upgrade: Option<bool>,
    pub streaming_strategy: Option<StreamingStrategy>,
}

/// Which chunk of which file the gateway asks for next.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StreamingToken {
    pub file_id: String,
    pub index: u32,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StreamingCallbackHttpResponse {
    pub body: ByteBuf,
    pub token: Option<StreamingToken>,
}

candid::define_function!(pub CallbackFunc : (StreamingToken) -> (StreamingCallbackHttpResponse) query);

#[derive(CandidType, Deserialize, Clone, Debug)]
pub enum StreamingStrategy {
    Callback { callback: CallbackFunc, token: StreamingToken },
}
