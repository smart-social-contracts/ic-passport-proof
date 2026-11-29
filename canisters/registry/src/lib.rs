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
pub mod proposals;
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

#[ic_cdk::init]
fn init(args: InitArgs) {
    if let Err(reason) = change(|s| rules::install(s, &ctx(), &args)) {
        ic_cdk::trap(&reason);
    }
}

#[ic_cdk::post_upgrade]
fn post_upgrade() {
    change(|s| rules::upgraded(s, &ctx()));
}

/// The first argument of a call, if it is a nat64; None for anything else. inspect_message only ever drops a call it
/// has understood.
fn first_nat64_arg(arg: &[u8]) -> Option<u64> {
    candid::de::IDLDeserialize::new(arg).ok()?.get_value::<u64>().ok()
}

/// Drops an ingress call that the method would refuse, before it runs, so that it costs no cycles. This is only an
/// optimisation: the IC does not run it for calls from other canisters, and the methods check everything again.
#[ic_cdk::inspect_message]
fn inspect_message() {
    let refusal = match ic_cdk::api::msg_method_name().as_str() {
        "create_request" => read(|s| rules::check_requester(s, &msg_caller())).err(),
        "register_document" => first_nat64_arg(&ic_cdk::api::msg_arg_data())
            .and_then(|id| read(|s| rules::check_registration_request(s, time(), id)).err()),
        _ => None,
    };
    match refusal {
        Some(reason) => ic_cdk::trap(&reason),
        None => ic_cdk::api::accept_message(),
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
    use candid_parser::utils::{service_equal, CandidSource};

    /// registry.did is the published interface, written by hand in the form the app's and the SDK's tests read (one
    /// type per line). It must describe exactly the service this code exports.
    #[test]
    fn the_candid_file_is_the_interface_of_the_code() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("registry.did");
        let exported = super::__export_service();
        service_equal(CandidSource::Text(&exported), CandidSource::File(&path))
            .unwrap_or_else(|e| panic!("registry.did and the code differ: {e}\nthe code exports:\n{exported}"));
    }

    #[test]
    fn a_request_id_is_read_from_the_arguments_of_register_document() {
        let proofs: Vec<super::Proof> = vec![];
        let arg = candid::encode_args((1_234_567u64, proofs)).unwrap();
        assert_eq!(super::first_nat64_arg(&arg), Some(1_234_567));
        assert_eq!(super::first_nat64_arg(&candid::encode_args((5u64,)).unwrap()), Some(5));
        // anything else is not read, so the call goes on to the method
        for arg in [candid::encode_args(("text",)).unwrap(), candid::encode_args(()).unwrap(), b"DIDL".to_vec(), vec![]] {
            assert_eq!(super::first_nat64_arg(&arg), None);
        }
        assert_eq!(super::first_nat64_arg(&candid::encode_args((candid::Nat::from(5u8),)).unwrap()), None);
    }
}
