//! ic-passport-proof verifier canister.
//!
//! Verifies UltraHonk proofs (Barretenberg v5.0.0 format, Keccak transcript) against verification keys it stores by
//! `circuit_id`. It has no other state: requests, nullifiers and trust anchors live in the registry canister.
//!
//! - Keys and the change log are in stable memory, so upgrades keep them.
//! - Every state change goes through [`is_authorised`]. Today it means "a controller of this canister"; a
//!   governance canister can take over by becoming the controller or by changing that one function.
//! - `verify` is open only to the client canisters the controllers list (the registry). Anyone else could otherwise
//!   make this canister spend ~0.2B cycles per call on garbage proofs.
use std::{borrow::Cow, cell::RefCell};

use candid::{CandidType, Decode, Deserialize, Encode, Principal};
use ic_stable_structures::{
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
    storable::Bound,
    DefaultMemoryImpl, StableBTreeMap, Storable,
};
use sha2::{Digest, Sha256};
use ultrahonk_no_std::{key::VerificationKey, verify as honk_verify, ProofType, PUB_SIZE};

type Memory = VirtualMemory<DefaultMemoryImpl>;

/// Upper bounds on argument sizes: real proofs are 7–11 KB, keys 1,888 bytes.
const MAX_PROOF_BYTES: usize = 64 * 1024;
const MAX_VK_BYTES: usize = 16 * 1024;
const MAX_PUBLIC_INPUTS: usize = 256;
const MAX_CLIENTS: usize = 16;
const MAX_LOG_PAGE: u32 = 1000;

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

#[derive(CandidType, Deserialize, Clone, Debug)]
struct StoredVk {
    #[serde(with = "serde_bytes")]
    vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    sha256: Vec<u8>,
    flavour: Flavour,
    log_n: u64,
    num_public_inputs: u64,
    set_at_ns: u64,
    set_by: Principal,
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

/// One entry of the append-only change log.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub seq: u64,
    pub at_ns: u64,
    pub by: Principal,
    /// `install`, `upgrade`, `set_vk`, `remove_vk` or `set_clients`.
    pub kind: String,
    /// The circuit concerned (empty for other kinds).
    pub circuit_id: String,
    /// sha256 of the new key (`set_vk`), of the removed key (`remove_vk`), or of the client list (`set_clients`).
    #[serde(with = "serde_bytes")]
    pub sha256: Vec<u8>,
    pub summary: String,
}

#[derive(CandidType, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Metrics {
    pub verify_calls: u64,
    pub verify_ok: u64,
    pub last_verify_instructions: u64,
    pub max_verify_instructions: u64,
}

macro_rules! candid_storable {
    ($t:ty) => {
        impl Storable for $t {
            fn to_bytes(&self) -> Cow<'_, [u8]> {
                Cow::Owned(Encode!(self).expect("candid encode"))
            }
            fn into_bytes(self) -> Vec<u8> {
                Encode!(&self).expect("candid encode")
            }
            fn from_bytes(bytes: Cow<[u8]>) -> Self {
                Decode!(bytes.as_ref(), Self).expect("candid decode")
            }
            const BOUND: Bound = Bound::Unbounded;
        }
    };
}
candid_storable!(StoredVk);
candid_storable!(LogEntry);

const MEM_VKS: MemoryId = MemoryId::new(0);
const MEM_LOG: MemoryId = MemoryId::new(1);
const MEM_CLIENTS: MemoryId = MemoryId::new(2);

thread_local! {
    static MM: RefCell<MemoryManager<DefaultMemoryImpl>> = RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));
    static VKS: RefCell<StableBTreeMap<String, StoredVk, Memory>> =
        RefCell::new(StableBTreeMap::init(MM.with(|m| m.borrow().get(MEM_VKS))));
    static LOG: RefCell<StableBTreeMap<u64, LogEntry, Memory>> =
        RefCell::new(StableBTreeMap::init(MM.with(|m| m.borrow().get(MEM_LOG))));
    /// Principal bytes of the canisters allowed to call `verify`.
    static CLIENTS: RefCell<StableBTreeMap<Vec<u8>, (), Memory>> =
        RefCell::new(StableBTreeMap::init(MM.with(|m| m.borrow().get(MEM_CLIENTS))));
    /// Heap only: reset by an upgrade. For cost measurements, not for decisions.
    static METRICS: RefCell<Metrics> = RefCell::new(Metrics::default());
}

/// What a caller wants to do. Every state change and every verification goes through [`is_authorised`].
#[derive(Clone, Copy, Debug)]
pub enum Action {
    ManageKeys,
    ManageClients,
    Verify,
}

/// The single authorisation rule. A governance canister takes over by becoming the controller, or by replacing the
/// `ManageKeys`/`ManageClients` arm here.
pub fn is_authorised(caller: &Principal, action: Action) -> bool {
    match action {
        Action::ManageKeys | Action::ManageClients => ic_cdk::api::is_controller(caller),
        Action::Verify => {
            ic_cdk::api::is_controller(caller) || CLIENTS.with(|c| c.borrow().contains_key(&caller.as_slice().to_vec()))
        }
    }
}

fn sha256(b: &[u8]) -> Vec<u8> {
    Sha256::digest(b).to_vec()
}

fn hex8(b: &[u8]) -> String {
    b.iter().take(8).map(|x| format!("{x:02x}")).collect()
}

/// `circuit_id` is a short name such as `request_aa_rsa2048` or `reg_dsc_rsa4096_sha256`: 1–64 of `[a-z0-9_]`.
pub fn valid_circuit_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

fn append_log(kind: &str, circuit_id: &str, sha: Vec<u8>, summary: String) {
    LOG.with(|l| {
        let mut l = l.borrow_mut();
        let seq = l.last_key_value().map(|(k, _)| k + 1).unwrap_or(0);
        l.insert(
            seq,
            LogEntry {
                seq,
                at_ns: ic_cdk::api::time(),
                by: ic_cdk::api::msg_caller(),
                kind: kind.to_string(),
                circuit_id: circuit_id.to_string(),
                sha256: sha,
                summary,
            },
        );
    });
}

#[ic_cdk::init]
fn init() {
    append_log("install", "", vec![], "verifier installed".to_string());
}

#[ic_cdk::post_upgrade]
fn post_upgrade() {
    let n = VKS.with(|v| v.borrow().len());
    append_log("upgrade", "", vec![], format!("verifier upgraded; {n} keys kept"));
}

/// Store (or replace) the verification key of `circuit_id`. Returns the key's sha256.
#[ic_cdk::update]
fn set_vk(circuit_id: String, vk: Vec<u8>, flavour: Flavour) -> Result<Vec<u8>, String> {
    let caller = ic_cdk::api::msg_caller();
    if !is_authorised(&caller, Action::ManageKeys) {
        return Err("not authorised: only controllers may change verification keys".into());
    }
    if !valid_circuit_id(&circuit_id) {
        return Err("invalid circuit_id: use 1-64 of [a-z0-9_]".into());
    }
    if vk.len() > MAX_VK_BYTES {
        return Err(format!("verification key too large: {} bytes", vk.len()));
    }
    let parsed = VerificationKey::<()>::try_from(&vk[..]).map_err(|e| format!("invalid verification key: {e}"))?;
    let num_public_inputs = parsed
        .combined_input_size
        .checked_sub(8)
        .ok_or("invalid verification key: fewer inputs than the pairing point object")?;
    let sha = sha256(&vk);
    let entry = StoredVk {
        vk,
        sha256: sha.clone(),
        flavour,
        log_n: parsed.log_circuit_size,
        num_public_inputs,
        set_at_ns: ic_cdk::api::time(),
        set_by: caller,
    };
    let previous = VKS.with(|v| v.borrow_mut().insert(circuit_id.clone(), entry));
    let summary = match previous {
        Some(p) => format!("replaced {} ({:?}) with {} ({flavour:?}), log_n {}", hex8(&p.sha256), p.flavour, hex8(&sha), parsed.log_circuit_size),
        None => format!("added {} ({flavour:?}), log_n {}, {num_public_inputs} public inputs", hex8(&sha), parsed.log_circuit_size),
    };
    append_log("set_vk", &circuit_id, sha.clone(), summary);
    Ok(sha)
}

#[ic_cdk::update]
fn remove_vk(circuit_id: String) -> Result<(), String> {
    if !is_authorised(&ic_cdk::api::msg_caller(), Action::ManageKeys) {
        return Err("not authorised: only controllers may change verification keys".into());
    }
    match VKS.with(|v| v.borrow_mut().remove(&circuit_id)) {
        None => Err(format!("unknown circuit_id {circuit_id}")),
        Some(p) => {
            append_log("remove_vk", &circuit_id, p.sha256.clone(), format!("removed {}", hex8(&p.sha256)));
            Ok(())
        }
    }
}

/// Replace the list of canisters allowed to call `verify`.
#[ic_cdk::update]
fn set_clients(clients: Vec<Principal>) -> Result<(), String> {
    if !is_authorised(&ic_cdk::api::msg_caller(), Action::ManageClients) {
        return Err("not authorised: only controllers may change the client list".into());
    }
    if clients.len() > MAX_CLIENTS {
        return Err(format!("at most {MAX_CLIENTS} clients"));
    }
    let mut sorted: Vec<Vec<u8>> = clients.iter().map(|p| p.as_slice().to_vec()).collect();
    sorted.sort();
    sorted.dedup();
    let mut h = Sha256::new();
    for p in &sorted {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    CLIENTS.with(|c| {
        let mut c = c.borrow_mut();
        let old: Vec<Vec<u8>> = c.iter().map(|e| e.key().clone()).collect();
        for k in old {
            c.remove(&k);
        }
        for p in &sorted {
            c.insert(p.clone(), ());
        }
    });
    let names: Vec<String> = sorted.iter().map(|b| Principal::from_slice(b).to_text()).collect();
    append_log("set_clients", "", h.finalize().to_vec(), format!("clients: [{}]", names.join(", ")));
    Ok(())
}

/// Verify `proof` for `circuit_id`. `public_inputs` is the concatenation of 32-byte big-endian field elements.
#[ic_cdk::update]
fn verify(circuit_id: String, proof: Vec<u8>, public_inputs: Vec<u8>) -> Result<(), String> {
    let start = ic_cdk::api::performance_counter(0);
    if !is_authorised(&ic_cdk::api::msg_caller(), Action::Verify) {
        return Err("not authorised: caller is not a client of this verifier".into());
    }
    let r = verify_inner(&circuit_id, proof, &public_inputs);
    let used = ic_cdk::api::performance_counter(0) - start;
    METRICS.with(|m| {
        let mut m = m.borrow_mut();
        m.verify_calls += 1;
        if r.is_ok() {
            m.verify_ok += 1;
        }
        m.last_verify_instructions = used;
        m.max_verify_instructions = m.max_verify_instructions.max(used);
    });
    r
}

fn verify_inner(circuit_id: &str, proof: Vec<u8>, public_inputs: &[u8]) -> Result<(), String> {
    if proof.len() > MAX_PROOF_BYTES {
        return Err(format!("proof too large: {} bytes", proof.len()));
    }
    if public_inputs.len() % PUB_SIZE != 0 || public_inputs.len() / PUB_SIZE > MAX_PUBLIC_INPUTS {
        return Err("public_inputs must be at most 256 words of 32 bytes".into());
    }
    let stored = VKS
        .with(|v| v.borrow().get(&circuit_id.to_string()))
        .ok_or_else(|| format!("unknown circuit_id {circuit_id}"))?;
    let pubs: Vec<[u8; PUB_SIZE]> =
        public_inputs.chunks_exact(PUB_SIZE).map(|c| c.try_into().expect("chunk of 32")).collect();
    let proof = match stored.flavour {
        Flavour::Zk => ProofType::ZK(proof.into_boxed_slice()),
        Flavour::Plain => ProofType::Plain(proof.into_boxed_slice()),
    };
    honk_verify::<()>(&stored.vk, &proof, &pubs).map_err(|e| format!("proof rejected: {e}"))
}

#[ic_cdk::query]
fn vkeys() -> Vec<VkInfo> {
    VKS.with(|v| {
        v.borrow()
            .iter()
            .map(|e| {
                let (k, s) = (e.key().clone(), e.value());
                VkInfo {
                    circuit_id: k,
                    sha256: s.sha256,
                    flavour: s.flavour,
                    log_n: s.log_n,
                    num_public_inputs: s.num_public_inputs,
                    set_at_ns: s.set_at_ns,
                }
            })
            .collect()
    })
}

/// The stored key itself, so anyone can compare it with the key built from the published circuit.
#[ic_cdk::query]
fn vk(circuit_id: String) -> Option<Vec<u8>> {
    VKS.with(|v| v.borrow().get(&circuit_id).map(|s| s.vk))
}

#[ic_cdk::query]
fn clients() -> Vec<Principal> {
    CLIENTS.with(|c| c.borrow().iter().map(|e| Principal::from_slice(e.key())).collect())
}

/// `limit` entries of the change log from `seq = from` on (at most 1000).
#[ic_cdk::query]
fn change_log(from: u64, limit: u32) -> Vec<LogEntry> {
    let limit = limit.min(MAX_LOG_PAGE) as usize;
    LOG.with(|l| l.borrow().range(from..).take(limit).map(|e| e.value()).collect())
}

#[ic_cdk::query]
fn metrics() -> Metrics {
    METRICS.with(|m| m.borrow().clone())
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    /// `verifier.did` is the published interface; it must match the code. `UPDATE_DID=1 cargo test` rewrites it.
    #[test]
    fn candid_file_is_current() {
        let did = super::__export_service();
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/verifier.did");
        if std::env::var("UPDATE_DID").is_ok() {
            std::fs::write(path, &did).unwrap();
        }
        let committed = std::fs::read_to_string(path).unwrap_or_default();
        assert_eq!(committed, did, "verifier.did is out of date: run UPDATE_DID=1 cargo test -p ipp_verifier");
    }

    #[test]
    fn circuit_ids() {
        assert!(super::valid_circuit_id("request_aa_rsa2048"));
        assert!(!super::valid_circuit_id("Request"));
        assert!(!super::valid_circuit_id("a-b"));
        assert!(!super::valid_circuit_id(""));
    }
}
