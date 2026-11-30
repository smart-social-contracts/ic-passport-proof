//! All state, in stable memory: nothing the registry decides with lives on the heap, so an upgrade keeps everything.
//!
//! # Memory layout
//!
//! Stable memory is split by `ic-stable-structures`' `MemoryManager` (bucket size 128 pages = 8 MiB) into the
//! virtual memories below. An id is never reused for another purpose; a new kind of state takes the next free id.
//!
//! | Id | Name | Structure | Key | Value |
//! |---:|---|---|---|---|
//! | 0 | `config` | cell | | [`Config`]: test mode, next proposal id, the registration token bucket |
//! | 1 | `requests` | B-tree | request id (u64) | [`Request`] |
//! | 2 | `results` | B-tree | request id | [`StoredResult`]: the answer of a verified request |
//! | 3 | `nullifiers` | B-tree | scope_id ‖ nullifier (64 bytes) | [`NullifierUse`]. Kept for ever |
//! | 4 | `expiry` | B-tree | (expires_at_ns, request id) | (): the order in which requests are deleted |
//! | 5 | `rates` | B-tree | requester | (window start ns, requests in the window) |
//! | 6 | `requesters` | B-tree | principal | (): who may create requests |
//! | 7 | `leaves` | B-tree | leaf index (u64) | the document leaf (32 bytes) |
//! | 8 | `leaf_index` | B-tree | document leaf | its index |
//! | 9 | `doc_tree` | cell | | [`DocTree`]: the frontier and the last 64 roots |
//! | 10 | `anchors` | B-tree | sha256 of the certificate | [`Anchor`]: the DER and its provenance |
//! | 11 | `csca_entries` | B-tree | CSCA leaf index (u64) | [`CscaLeaf`]: the leaf and the fields it hashes |
//! | 12 | `csca_roots` | cell | | [`Roots`]: the accepted trust-anchor roots, the current one last |
//! | 13 | `proposals` | B-tree | proposal id (u64) | [`StoredProposal`] |
//! | 14 | `log` | B-tree | seq (u64) | [`StoredLogEntry`]: the append-only change log |
//! | 15 | `metrics` | B-tree | method name | [`MetricRow`] |
//! | 16 | `vkeys` | B-tree | circuit_id | [`StoredVk`]: a verification key |
//! | 17 | `file_chunks` | B-tree | sha256 of a chunk | offset of the chunk in memory 18 (files.rs) |
//! | 18 | `file_data` | raw bytes | | the stored chunks, one after the other in the order they were uploaded |
//!
//! Records are stored in Candid (self-describing, so a later version can add an optional field and still read the old
//! records); keys and the fixed-size values use `ic-stable-structures`' own encodings of integers, byte arrays,
//! principals and tuples.
use std::borrow::Cow;

use candid::{CandidType, Decode, Deserialize, Encode, Principal};
use ic_stable_structures::{
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
    storable::Bound,
    DefaultMemoryImpl, StableBTreeMap, StableCell, Storable,
};
use serde_bytes::ByteBuf;

use crate::crypto::merkle::{IncrementalTree, DOCUMENT_TREE_DEPTH};
use crate::crypto::poseidon2::Word;
use crate::types::Flavour;

type Memory = VirtualMemory<DefaultMemoryImpl>;

macro_rules! candid_storable {
    ($($t:ty),*) => {$(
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
    )*};
}
candid_storable!(Config, Request, StoredResult, NullifierUse, Anchor, CscaLeaf, StoredProposal, StoredLogEntry, MetricRow, StoredVk);

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct Config {
    /// Fixed at install. A test-mode registry accepts synthetic trust anchors and marks its results "test".
    pub test_mode: bool,
    pub next_proposal_id: u64,
    /// The registration token bucket: (tokens in millionths, the time it was last refilled). None: full.
    pub registration_bucket: Option<(i64, u64)>,
    /// Bytes of memory 18 in use: where the next stored chunk goes. None: nothing stored.
    pub file_bytes: Option<u64>,
}

impl Default for Config {
    fn default() -> Self {
        Config { test_mode: false, next_proposal_id: 1, registration_bucket: None, file_bytes: None }
    }
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestState {
    Open,
    Verified,
    /// The attempt cap was reached.
    Failed,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct Request {
    pub requester: Principal,
    pub scope: String,
    pub mask: u8,
    pub min_age: u8,
    pub expires_at_ns: u64,
    pub created_at_ns: u64,
    pub nonce: ByteBuf,
    pub scope_id: ByteBuf,
    pub query_hash: ByteBuf,
    pub binding: ByteBuf,
    pub state: RequestState,
    /// Proofs that reached the verifier.
    pub attempts: u32,
    /// Registrations that reached the verifier.
    pub registrations: u32,
    /// Absent in requests stored before the field existed.
    pub return_url: Option<String>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct StoredResult {
    pub nullifier: ByteBuf,
    pub nationality: Option<String>,
    pub age_over: Option<u8>,
    pub expiry_checked: bool,
    /// The `chip_auth` public input: 0, 1 or 2.
    pub chip_auth: u8,
    pub verified_at_ns: u64,
    /// The request whose `aa_fresh` proof took this result's nullifier over.
    pub superseded_by: Option<u64>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct NullifierUse {
    pub request_id: u64,
    pub chip_auth: u8,
    pub at_ns: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct Anchor {
    pub der: ByteBuf,
    pub country: String,
    /// One CSCA leaf per code, in this order.
    pub issuing_states: Vec<String>,
    pub source: String,
    pub not_after: u64,
    pub added_at_ns: u64,
    pub proposal_id: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct CscaLeaf {
    pub leaf: ByteBuf,
    pub country: String,
    pub not_after: u64,
    pub fingerprint: ByteBuf,
    pub public_key: ByteBuf,
    pub cert_sha256: ByteBuf,
}

/// A certificate a pending proposal adds, with its leaves computed, so that applying only rebuilds the tree.
#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct PendingAnchor {
    pub der: ByteBuf,
    pub sha256: ByteBuf,
    pub country: String,
    pub source: String,
    pub public_key: ByteBuf,
    pub not_after: u64,
    /// Days since 1970-01-01 of the certificate's notAfter.
    pub not_after_day: i64,
    pub fingerprint: ByteBuf,
    /// (issuing-state code, leaf)
    pub leaves: Vec<(String, ByteBuf)>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct StoredProposal {
    pub applied_at_ns: Option<u64>,
    pub sha256: ByteBuf,
    pub by: Principal,
    pub at_ns: u64,
    pub summary: String,
    /// Emptied when the proposal is applied: the certificates are then in `anchors`.
    pub add: Vec<PendingAnchor>,
    /// sha256 of the certificates to remove. Emptied when applied.
    pub remove: Vec<ByteBuf>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct StoredLogEntry {
    pub at_ns: u64,
    pub by: Principal,
    pub kind: String,
    pub summary: String,
    pub sha256: ByteBuf,
}

#[derive(CandidType, Deserialize, Clone, Debug, Default)]
pub struct MetricRow {
    pub calls: u64,
    pub last_instructions: u64,
    pub max_instructions: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct StoredVk {
    pub vk: ByteBuf,
    pub sha256: ByteBuf,
    pub flavour: Flavour,
    pub log_n: u64,
    pub num_public_inputs: u64,
    pub set_at_ns: u64,
    pub set_by: Principal,
}

/// The document tree: the frontier of the depth-24 tree and its most recent roots, oldest first.
/// Stored as the frontier (crypto/merkle.rs `to_bytes`, 777 bytes) followed by the roots, 32 bytes each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocTree {
    pub tree: IncrementalTree,
    pub recent_roots: Vec<Word>,
}

const FRONTIER_BYTES: usize = 9 + 32 * DOCUMENT_TREE_DEPTH;

impl Default for DocTree {
    fn default() -> Self {
        DocTree { tree: IncrementalTree::new(DOCUMENT_TREE_DEPTH), recent_roots: vec![] }
    }
}

impl Storable for DocTree {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        let mut out = self.tree.to_bytes();
        out.extend(self.recent_roots.iter().flatten());
        Cow::Owned(out)
    }
    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes().into_owned()
    }
    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let (frontier, roots) = bytes.split_at(FRONTIER_BYTES);
        DocTree {
            tree: IncrementalTree::from_bytes(frontier).expect("a stored frontier"),
            recent_roots: words(roots),
        }
    }
    const BOUND: Bound = Bound::Unbounded;
}

/// Trust-anchor roots that registrations may use, oldest first: 32 bytes each.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Roots(pub Vec<Word>);

impl Storable for Roots {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.0.concat())
    }
    fn into_bytes(self) -> Vec<u8> {
        self.0.concat()
    }
    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        Roots(words(&bytes))
    }
    const BOUND: Bound = Bound::Unbounded;
}

fn words(bytes: &[u8]) -> Vec<Word> {
    bytes.chunks_exact(32).map(|w| w.try_into().expect("a chunk of 32 bytes")).collect()
}

pub struct State {
    pub config: StableCell<Config, Memory>,
    pub requests: StableBTreeMap<u64, Request, Memory>,
    pub results: StableBTreeMap<u64, StoredResult, Memory>,
    pub nullifiers: StableBTreeMap<[u8; 64], NullifierUse, Memory>,
    pub expiry: StableBTreeMap<(u64, u64), (), Memory>,
    pub rates: StableBTreeMap<Principal, (u64, u32), Memory>,
    pub requesters: StableBTreeMap<Principal, (), Memory>,
    pub leaves: StableBTreeMap<u64, Word, Memory>,
    pub leaf_index: StableBTreeMap<Word, u64, Memory>,
    pub doc_tree: StableCell<DocTree, Memory>,
    pub anchors: StableBTreeMap<[u8; 32], Anchor, Memory>,
    pub csca_entries: StableBTreeMap<u64, CscaLeaf, Memory>,
    pub csca_roots: StableCell<Roots, Memory>,
    pub proposals: StableBTreeMap<u64, StoredProposal, Memory>,
    pub log: StableBTreeMap<u64, StoredLogEntry, Memory>,
    pub metrics: StableBTreeMap<String, MetricRow, Memory>,
    pub vkeys: StableBTreeMap<String, StoredVk, Memory>,
    pub file_chunks: StableBTreeMap<[u8; 32], u64, Memory>,
    pub file_data: Memory,
}

impl State {
    /// Opens the state in `memory`: what is there is kept, what is not starts empty.
    pub fn open(memory: DefaultMemoryImpl) -> Self {
        let manager = MemoryManager::init(memory);
        let at = |id: u8| manager.get(MemoryId::new(id));
        State {
            config: StableCell::init(at(0), Config::default()),
            requests: StableBTreeMap::init(at(1)),
            results: StableBTreeMap::init(at(2)),
            nullifiers: StableBTreeMap::init(at(3)),
            expiry: StableBTreeMap::init(at(4)),
            rates: StableBTreeMap::init(at(5)),
            requesters: StableBTreeMap::init(at(6)),
            leaves: StableBTreeMap::init(at(7)),
            leaf_index: StableBTreeMap::init(at(8)),
            doc_tree: StableCell::init(at(9), DocTree::default()),
            anchors: StableBTreeMap::init(at(10)),
            csca_entries: StableBTreeMap::init(at(11)),
            csca_roots: StableCell::init(at(12), Roots::default()),
            proposals: StableBTreeMap::init(at(13)),
            log: StableBTreeMap::init(at(14)),
            metrics: StableBTreeMap::init(at(15)),
            vkeys: StableBTreeMap::init(at(16)),
            file_chunks: StableBTreeMap::init(at(17)),
            file_data: at(18),
        }
    }

    pub fn test_mode(&self) -> bool {
        self.config.get().test_mode
    }

    pub fn environment(&self) -> &'static str {
        if self.test_mode() {
            "test"
        } else {
            "production"
        }
    }

    pub fn update_config(&mut self, change: impl FnOnce(&mut Config)) {
        let mut config = self.config.get().clone();
        change(&mut config);
        self.config.set(config);
    }

    /// Appends an entry to the change log and returns its sequence number.
    pub fn append_log(&mut self, at_ns: u64, by: Principal, kind: &str, summary: String, sha256: &[u8]) -> u64 {
        let seq = self.log.len();
        let entry = StoredLogEntry { at_ns, by, kind: kind.into(), summary, sha256: ByteBuf::from(sha256.to_vec()) };
        self.log.insert(seq, entry);
        seq
    }

    pub fn record_metric(&mut self, method: &str, instructions: u64) {
        let mut row = self.metrics.get(&method.to_string()).unwrap_or_default();
        row.calls += 1;
        row.last_instructions = instructions;
        row.max_instructions = row.max_instructions.max(instructions);
        self.metrics.insert(method.to_string(), row);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::poseidon2::FieldElement;

    #[test]
    fn the_document_tree_is_stored_as_frontier_then_roots() {
        let mut stored = DocTree::default();
        assert_eq!(stored.to_bytes().len(), 777);
        assert_eq!(DocTree::from_bytes(stored.to_bytes()), stored);
        stored.tree.insert(FieldElement::from(5u128)).unwrap();
        stored.recent_roots = vec![[1; 32], [2; 32]];
        let bytes = stored.to_bytes();
        assert_eq!(bytes.len(), 777 + 64);
        assert_eq!(&bytes[777..809], &[1; 32]);
        assert_eq!(DocTree::from_bytes(bytes), stored);
        let roots = Roots(vec![[7; 32], [8; 32]]);
        assert_eq!(Roots::from_bytes(roots.to_bytes()), roots);
    }

    /// A request stored by a version that had no return link reads back with none.
    #[test]
    fn a_request_stored_before_return_urls_existed_is_read_back_without_one() {
        #[derive(CandidType)]
        struct Before {
            requester: Principal,
            scope: String,
            mask: u8,
            min_age: u8,
            expires_at_ns: u64,
            created_at_ns: u64,
            nonce: ByteBuf,
            scope_id: ByteBuf,
            query_hash: ByteBuf,
            binding: ByteBuf,
            state: RequestState,
            attempts: u32,
            registrations: u32,
        }
        let old = Before {
            requester: Principal::anonymous(),
            scope: "s".into(),
            mask: 3,
            min_age: 18,
            expires_at_ns: 9,
            created_at_ns: 1,
            nonce: ByteBuf::from(vec![1]),
            scope_id: ByteBuf::from(vec![2]),
            query_hash: ByteBuf::from(vec![3]),
            binding: ByteBuf::from(vec![4]),
            state: RequestState::Open,
            attempts: 2,
            registrations: 1,
        };
        let read = Request::from_bytes(Cow::Owned(Encode!(&old).unwrap()));
        assert_eq!((read.scope.as_str(), read.attempts, read.registrations, read.return_url), ("s", 2, 1, None));
    }

    /// What an upgrade does: the heap goes, the memory stays, and the state is opened again from it.
    #[test]
    fn reopening_the_memory_finds_everything() {
        let memory = DefaultMemoryImpl::default();
        let mut state = State::open(memory.clone());
        state.update_config(|c| c.test_mode = true);
        state.requesters.insert(Principal::anonymous(), ());
        state.leaves.insert(3, [9; 32]);
        state.append_log(1, Principal::anonymous(), "init", "x".into(), &[]);
        state.record_metric("m", 10);
        state.record_metric("m", 4);
        drop(state);
        let state = State::open(memory);
        assert!(state.test_mode());
        assert_eq!(state.requesters.len(), 1);
        assert_eq!(state.leaves.get(&3), Some([9; 32]));
        assert_eq!(state.log.get(&0).unwrap().kind, "init");
        let row = state.metrics.get(&"m".to_string()).unwrap();
        assert_eq!((row.calls, row.last_instructions, row.max_instructions), (2, 4, 10));
    }
}
