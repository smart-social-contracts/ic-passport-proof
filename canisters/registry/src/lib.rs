//! ic-passport-proof registry canister: requests, the document tree, nullifiers, trust anchors, the change log, and
//! the verification of the proofs, in one canister.
//!
//! This file is the Candid interface (registry.did) and the glue to the IC. The rules are in rules.rs and anchors.rs,
//! the state and its stable-memory layout in state.rs, the proof verification in verifier.rs, the encodings shared
//! with the circuits in crypto/. See canisters/README.md for the API in plain words.
//!
//! A proof is verified by a plain function call inside `submit_proof` and `register_document`, so each of them is
//! one message: it runs to the end or, if it traps, changes nothing. Only `create_request` waits for another
//! canister (the management canister's `raw_rand`, for the nonce).
use std::cell::RefCell;

use candid::Principal;
use ic_cdk::api::{canister_self, is_controller, msg_caller, performance_counter, time};
use ic_stable_structures::DefaultMemoryImpl;
use serde_bytes::ByteBuf;

pub mod anchors;
pub mod crypto;
pub mod dates;
pub mod der;
pub mod door;
pub mod files;
pub mod proposals;
pub mod return_url;
pub mod rules;
pub mod state;
#[cfg(test)]
mod test_support;
pub mod types;
pub mod verifier;

use rules::Ctx;
use state::State;
use types::*;

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::open(DefaultMemoryImpl::default()));
}

fn read<T>(f: impl FnOnce(&State) -> T) -> T {
    STATE.with_borrow(f)
}

fn change<T>(f: impl FnOnce(&mut State) -> T) -> T {
    STATE.with_borrow_mut(f)
}

fn ctx() -> Ctx {
    let caller = msg_caller();
    Ctx { now: time(), canister: canister_self(), caller, caller_is_controller: is_controller(&caller) }
}

/// Records the instructions of the whole call so far (performance counter 1: every message of the call).
fn record_metric(method: &str) {
    change(|s| s.record_metric(method, performance_counter(1)));
}

/// Verifies a proof and records what the verification cost.
fn verify_and_count(circuit_id: &str, proof: &[u8], public_inputs: &[u8]) -> Result<(), String> {
    let before = performance_counter(0);
    let verdict = read(|s| verifier::verify(s, circuit_id, proof, public_inputs));
    change(|s| s.record_metric("verify", performance_counter(0) - before));
    verdict
}

// ---- lifecycle ---------------------------------------------------------------------------------------------------

/// The `mock-verifier` build is a test double that verifies no proof. It runs in test mode only, where every result
/// is marked "test": installed or upgraded as a production registry it traps, so it can never answer as one.
fn refuse_the_test_double_in_production(test_mode: bool) {
    if cfg!(feature = "mock-verifier") && !test_mode {
        ic_cdk::trap("this is the mock-verifier build, a test double that verifies no proof: it runs in test mode only");
    }
}

#[ic_cdk::init]
fn init(args: InitArgs) {
    refuse_the_test_double_in_production(args.test_mode);
    files::embedded(); // read the files manifest now: an install of a build whose manifest is bad fails here, not later
    if let Err(reason) = change(|s| rules::install(s, &ctx(), &args)) {
        ic_cdk::trap(&reason);
    }
}

#[ic_cdk::post_upgrade]
fn post_upgrade() {
    refuse_the_test_double_in_production(read(State::test_mode));
    files::embedded(); // and an upgrade to such a build fails here, with the old code and state kept
    change(|s| rules::upgraded(s, &ctx()));
}

/// Lets an ingress call in only if door.rs says so: a call that is dropped here costs the canister nothing, and the
/// caller sees the reason.
#[ic_cdk::inspect_message]
fn inspect_message() {
    let (method, arg) = (ic_cdk::api::msg_method_name(), ic_cdk::api::msg_arg_data());
    match read(|s| door::inspect(s, &ctx(), &method, &arg)) {
        Ok(()) => ic_cdk::api::accept_message(),
        Err(reason) => ic_cdk::trap(&reason),
    }
}

// ---- requests ----------------------------------------------------------------------------------------------------

/// Create a request; the caller, a listed requester, becomes its requester. Returns the request id.
#[ic_cdk::update]
async fn create_request(spec: RequestSpec) -> Result<u64, String> {
    change(|s| rules::begin_create_request(s, &ctx(), &spec))?;
    let rand = match ic_cdk::call::Call::unbounded_wait(Principal::management_canister(), "raw_rand").await {
        Ok(reply) => reply.candid::<Vec<u8>>().map_err(|e| format!("raw_rand failed: {e}"))?,
        Err(e) => return Err(format!("raw_rand failed: {e}")),
    };
    let id = change(|s| rules::finish_create_request(s, &ctx(), &spec, &rand))?;
    record_metric("create_request");
    Ok(id)
}

/// What the phone needs to build the proof: nonce, binding, scope_id, aa_challenge, query and status.
#[ic_cdk::query]
fn request_info(request_id: u64) -> Option<RequestInfo> {
    read(|s| rules::request_info(s, &ctx(), request_id))
}

/// The answer to a request. Only its requester gets it.
#[ic_cdk::query]
fn result(request_id: u64) -> Option<RequestResult> {
    read(|s| rules::result(s, &ctx(), request_id))
}

/// Answer a request with a request-circuit proof. Anyone may call it (the app calls as anonymous).
#[ic_cdk::update]
fn submit_proof(request_id: u64, proof: Proof) -> Result<Verified, String> {
    let ctx = ctx();
    let ticket = read(|s| rules::check_submit(s, &ctx, request_id, &proof))?;
    let verdict = verify_and_count(&proof.circuit_id, &proof.proof, &proof.public_inputs);
    let outcome = change(|s| rules::finish_submit(s, &ctx, ticket, verdict));
    record_metric("submit_proof");
    outcome
}

// ---- documents ---------------------------------------------------------------------------------------------------

/// Register a document for an open request of an allowed requester: the CSCA->DSC, DSC->SOD and SOD->DG proofs, in
/// this order, verified one at a time up to the first that fails. Appends the leaf. A request allows 3 registrations.
#[ic_cdk::update]
fn register_document(request_id: u64, proofs: Vec<Proof>) -> Result<LeafInfo, String> {
    let ctx = ctx();
    let ticket = read(|s| rules::check_register(s, &ctx, request_id, &proofs))?;
    let failure = proofs
        .iter()
        .enumerate()
        .find_map(|(step, p)| verify_and_count(&p.circuit_id, &p.proof, &p.public_inputs).err().map(|reason| (step, reason)));
    let outcome = change(|s| rules::finish_register(s, &ctx, ticket, &proofs, failure));
    record_metric("register_document");
    outcome
}

#[ic_cdk::query]
fn document_tree() -> TreeInfo {
    read(rules::document_tree)
}

/// Leaves start .. start+limit (at most 8192), 32 bytes each, for the phone to compute its own path.
#[ic_cdk::query]
fn leaves(start: u64, limit: u32) -> Vec<ByteBuf> {
    read(|s| rules::leaves(s, start, limit))
}

// ---- trust anchors -----------------------------------------------------------------------------------------------

#[ic_cdk::query]
fn csca_root() -> ByteBuf {
    ByteBuf::from(read(anchors::csca_root).to_vec())
}

/// The CSCA tree's leaves in tree order.
#[ic_cdk::query]
fn csca_leaves() -> Vec<ByteBuf> {
    read(anchors::csca_leaves)
}

/// CSCA tree leaves start .. start+limit (at most 1000) with the fields they hash: the phone downloads them all and
/// computes its own path, so the canister does not learn which country's certificate it uses.
#[ic_cdk::query]
fn csca_entries(start: u64, limit: u32) -> Vec<CscaEntry> {
    read(|s| anchors::csca_entries(s, start, limit))
}

/// Trust anchors ordered by certificate sha256, with DER and provenance (at most 100 per page).
#[ic_cdk::query]
fn trust_anchors(start: u32, limit: u32) -> Vec<TrustAnchor> {
    read(|s| anchors::trust_anchors(s, start, limit))
}

/// Controllers only. Validates an ipp-csca-proposal/1 file (PROPOSALS.md) and stores it as pending.
#[ic_cdk::update]
fn propose_update(proposal: String) -> Result<u64, String> {
    let id = change(|s| anchors::propose_update(s, &ctx(), &proposal))?;
    record_metric("propose_update");
    Ok(id)
}

/// Controllers only. Applies a pending proposal and appends it to the change log.
#[ic_cdk::update]
fn apply_update(proposal_id: u64) -> Result<LogEntry, String> {
    let entry = change(|s| anchors::apply_update(s, &ctx(), proposal_id))?;
    record_metric("apply_update");
    Ok(entry)
}

#[ic_cdk::query]
fn proposal(proposal_id: u64) -> Option<ProposalInfo> {
    read(|s| anchors::proposal(s, proposal_id))
}

// ---- who may ask -------------------------------------------------------------------------------------------------

/// The principals that may create requests. Empty means nobody may.
#[ic_cdk::query]
fn requesters() -> Vec<Principal> {
    read(rules::requesters)
}

/// Controllers only. Allows a principal to create requests; the change is appended to the change log.
#[ic_cdk::update]
fn add_requester(requester: Principal) -> Result<LogEntry, String> {
    let entry = change(|s| rules::add_requester(s, &ctx(), requester))?;
    record_metric("add_requester");
    Ok(entry)
}

/// Controllers only. Stops a principal creating requests, and stops registrations and proofs for its open ones.
#[ic_cdk::update]
fn remove_requester(requester: Principal) -> Result<LogEntry, String> {
    let entry = change(|s| rules::remove_requester(s, &ctx(), requester))?;
    record_metric("remove_requester");
    Ok(entry)
}

// ---- verification keys -------------------------------------------------------------------------------------------

/// Controllers only. Stores (or replaces) the verification key of `circuit_id`. Returns the key's sha256.
#[ic_cdk::update]
fn set_vk(circuit_id: String, vk: ByteBuf, flavour: Flavour) -> Result<ByteBuf, String> {
    change(|s| verifier::set_vk(s, &ctx(), &circuit_id, vk.into_vec(), flavour)).map(ByteBuf::from)
}

/// Controllers only.
#[ic_cdk::update]
fn remove_vk(circuit_id: String) -> Result<(), String> {
    change(|s| verifier::remove_vk(s, &ctx(), &circuit_id))
}

#[ic_cdk::query]
fn vkeys() -> Vec<VkInfo> {
    read(verifier::vkeys)
}

/// The stored key itself, so anyone can compare it with the key built from the published circuit.
#[ic_cdk::query]
fn vk(circuit_id: String) -> Option<ByteBuf> {
    read(|s| verifier::vk(s, &circuit_id))
}

/// Controllers only: verify one proof against a stored key, changing nothing. For checking a deployment, and for
/// measuring what a verification costs. `public_inputs` is the concatenation of 32-byte big-endian field elements.
#[ic_cdk::update]
fn verify(circuit_id: String, proof: ByteBuf, public_inputs: ByteBuf) -> Result<(), String> {
    if !rules::is_authorised(&ctx(), "verify") {
        return Err("not authorised: only controllers may call verify".into());
    }
    verify_and_count(&circuit_id, &proof, &public_inputs)
}

// ---- files -------------------------------------------------------------------------------------------------------

/// Anyone. Stores chunk `index` of the file `file_id` of the manifest, if `bytes` is exactly that chunk (its length and
/// sha256) and it is not stored yet. Returns what is still missing of the file.
#[ic_cdk::update]
fn upload_chunk(file_id: String, index: u32, bytes: ByteBuf) -> Result<FileStatus, String> {
    let status = change(|s| files::upload(s, &file_id, index, &bytes))?;
    record_metric("upload_chunk");
    Ok(status)
}

/// Controllers only. Removes the stored chunks that the manifest of this build no longer names (after an upgrade that
/// changed it) and reuses their space; the change is in the change log. Refused if there is nothing to remove.
#[ic_cdk::update]
fn prune_chunks() -> Result<LogEntry, String> {
    let entry = change(|s| files::prune_chunks(s, &ctx(), files::embedded()))?;
    record_metric("prune_chunks");
    Ok(entry)
}

/// Every file of the manifest and which of its chunks are not stored yet.
#[ic_cdk::query]
fn files() -> Vec<FileStatus> {
    read(files::list)
}

/// The HTTP gateway's entry: `GET /files/<file id>` (and `?chunk=<n>` for one chunk). Answers are not certified.
#[ic_cdk::query]
fn http_request(request: HttpRequest) -> HttpResponse {
    read(|s| files::http_request(s, canister_self(), &request))
}

/// The gateway's callback for the chunks of a file after the first.
#[ic_cdk::query]
fn http_request_streaming_callback(token: StreamingToken) -> StreamingCallbackHttpResponse {
    read(|s| files::streaming_callback(s, &token)).unwrap_or_else(|reason| ic_cdk::trap(&reason))
}

// ---- operations --------------------------------------------------------------------------------------------------

/// Entries seq = start .. start+limit (at most 1000). The log is append-only.
#[ic_cdk::query]
fn change_log(start: u64, limit: u32) -> Vec<LogEntry> {
    read(|s| rules::change_log(s, start, limit))
}

#[ic_cdk::query]
fn status() -> Status {
    let mut status = read(|s| rules::status(s, &ctx()));
    if cfg!(feature = "mock-verifier") {
        status.version += "+mock-verifier: TEST DOUBLE, proofs are not verified";
    }
    status
}

/// Instructions used by each update method (performance counter 1), and by each verification (`verify`).
#[ic_cdk::query]
fn metrics() -> Vec<Metric> {
    read(rules::metrics)
}

/// The interface, as tools that predate the `candid:service` metadata ask for it.
#[ic_cdk::query]
fn __get_candid_interface_tmp_hack() -> String {
    include_str!("../registry.did").to_string()
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use candid_parser::utils::{service_compatible, service_equal, CandidSource};

    /// registry.did is the published interface, written by hand in the form the app's and the SDK's tests read (one
    /// type per line). It must describe exactly the service this code exports.
    #[test]
    fn the_candid_file_is_the_interface_of_the_code() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("registry.did");
        let exported = super::__export_service();
        service_equal(CandidSource::Text(&exported), CandidSource::File(&path))
            .unwrap_or_else(|e| panic!("registry.did and the code differ: {e}\nthe code exports:\n{exported}"));
    }

    /// The interface only gains: whatever a client of the interface before the return link and the files (the file in
    /// tests/fixtures) sent or decoded still works. An argument may gain an optional field, a result any field, and the
    /// service new methods; changing a type or removing a method would fail this.
    #[test]
    fn a_client_of_the_interface_before_the_return_link_and_the_files_still_works() {
        let before = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/registry-before-return-url-and-files.did");
        let exported = super::__export_service();
        service_compatible(CandidSource::Text(&exported), CandidSource::File(&before))
            .unwrap_or_else(|e| panic!("this interface cannot stand in for the one before it: {e}"));
    }
}
