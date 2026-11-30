//! The registry's rules for requests, proofs and registrations (docs/design/protocol.md sections 3-8), over the
//! state and a [`Ctx`] (the time, the caller), so that they run in host tests as they run in the canister.
//!
//! A proof is verified inside the call, between a `check_*` and a `finish_*`:
//! `check_*` only reads and refuses everything that needs no verification (so `inspect_message` runs it too, to turn
//! such a call away before it costs anything: door.rs); lib.rs then runs the verifier; `finish_*`
//! records the outcome. A refusal returns `Err` and has changed nothing, except that what the verifier rejected is
//! counted: as an attempt of the request, or as one of its registrations and against the bucket of failed ones.
use candid::Principal;
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};

use crate::crypto::poseidon2::{field, Word};
use crate::crypto::public_inputs::{self, small, word_of_u64, RequestInputs};
use crate::crypto::request::{self, Binding};
use crate::dates;
use crate::return_url;
use crate::state::{NullifierUse, Request, RequestState, State, StoredResult};
use crate::types::*;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// Limits. Changing one is a code change, reviewed like any other.
/// Verifications per request; then it is closed.
pub const MAX_ATTEMPTS: u32 = 5;
/// Registrations per request, successful or not (each is up to 3 verifications). One document needs one; the other
/// two cover a retry after a lost reply. A request has one answer, so it never needs more.
pub const MAX_REGISTRATIONS_PER_REQUEST: u32 = 3;
/// The allowlist is read whole by the `requesters` query.
pub const MAX_REQUESTERS: u64 = 1000;
const SEC: u64 = 1_000_000_000;
/// Longest request lifetime.
const MAX_TTL_NS: u64 = 24 * 3600 * SEC;
/// Requests and results are deleted this long after they expire.
const RETENTION_NS: u64 = 30 * 24 * 3600 * SEC;
const MAX_SCOPE_BYTES: usize = 256;
const MAX_AGE: u8 = 150;
const REQUEST_RATE_WINDOW_NS: u64 = 60 * SEC;
/// Requests per requester per window.
const REQUEST_RATE_MAX: u32 = 120;
/// Failed registrations, all callers together (they are anonymous): a token bucket of failed verifications. A
/// rejected registration takes one token per proof that was verified. The bucket holds 30 and refills one per 12 s.
pub const REGISTRATION_BUCKET: i64 = 30;
const REGISTRATION_REFILL_NS: u64 = 12 * SEC;
/// Bucket arithmetic is in millionths of a token, so that it stays in integers.
const TOKEN: i64 = 1_000_000;
/// Expired requests deleted per `create_request`.
const GC_PER_CALL: usize = 4;
/// `current_date` may be yesterday's until 00:10 UTC and tomorrow's from 23:50.
const DATE_GRACE_NS: u64 = 10 * 60 * SEC;
/// The document tree keeps this many roots.
pub const RECENT_ROOTS: usize = 64;
pub const MAX_PROOF_BYTES: usize = 64 * 1024;
const MAX_CIRCUIT_ID: usize = 64;
const MAX_PAGE_LEAVES: u32 = 8192;
const MAX_PAGE_LOG: u32 = 1000;

const MASK_NATIONALITY: u8 = 1;
const MASK_AGE: u8 = 2;
const MASK_NOT_EXPIRED: u8 = 4;
const MASK_REQUIRE_AA: u8 = 8;
const MASK_ALL: u8 = 15;

const REQUEST_PREFIX: &str = "request_";
/// The proofs of a registration, in order.
const REGISTRATION_PREFIXES: [&str; 3] = ["reg_dsc_", "reg_sod_", "reg_dg_"];

/// What a call runs with: the IC's time, this canister's id and the caller.
#[derive(Clone, Copy, Debug)]
pub struct Ctx {
    pub now: u64,
    pub canister: Principal,
    pub caller: Principal,
    pub caller_is_controller: bool,
}

/// The single authorisation rule for changes (R16). Today: a controller of this canister. A governance canister
/// takes over by becoming the controller, or by changing this function.
pub fn is_authorised(ctx: &Ctx, _action: &str) -> bool {
    ctx.caller_is_controller
}

/// `circuit_id` is a short name such as `request_aa_rsa` or `reg_dsc_rsa4096_sha256`: 1-64 of `[a-z0-9_]`.
pub fn valid_circuit_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_CIRCUIT_ID
        && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// The disclosed three-letter code from its big-endian word, or None if it is not three capital letters (the
/// circuits disclose Germany's "D<<" as "DEU").
pub fn nationality_text(word: &Word) -> Option<String> {
    let letters = &word[29..];
    (word[..29].iter().all(|b| *b == 0) && letters.iter().all(u8::is_ascii_uppercase))
        .then(|| String::from_utf8(letters.to_vec()).expect("capital letters are UTF-8"))
}

fn chip_auth(value: u8) -> ChipAuth {
    match value {
        1 => ChipAuth::aa_fresh,
        2 => ChipAuth::aa_skipped,
        _ => ChipAuth::none_unsupported,
    }
}

/// Takeover rank (protocol section 8): aa_fresh > none_unsupported = aa_skipped.
fn chip_auth_rank(value: u8) -> u8 {
    if value == 1 {
        2
    } else {
        1
    }
}

fn valid_request_id(id: u64) -> bool {
    0 < id && id < 1 << 63
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn bytes(word: &[u8]) -> ByteBuf {
    ByteBuf::from(word.to_vec())
}

// ---- installing and upgrading ------------------------------------------------------------------------------------

/// `args.requesters` are the principals allowed to create requests. An empty list is a closed registry: nobody may
/// ask until a controller adds a requester.
pub fn install(s: &mut State, ctx: &Ctx, args: &InitArgs) -> ApiResult<()> {
    s.update_config(|c| c.test_mode = args.test_mode);
    let summary = format!(
        "registry {VERSION} installed; proofs are verified in this canister; test_mode {}; {} requesters",
        args.test_mode,
        args.requesters.len()
    );
    s.append_log(ctx.now, ctx.caller, "init", summary, &[]);
    args.requesters.iter().try_for_each(|p| insert_requester(s, ctx, *p).map(|_| ()))
}

pub fn upgraded(s: &mut State, ctx: &Ctx) {
    let summary = format!(
        "registry upgraded to {VERSION}; {} documents, {} trust anchors, {} requesters, {} verification keys kept",
        s.doc_tree.get().tree.size(),
        s.anchors.len(),
        s.requesters.len(),
        s.vkeys.len()
    );
    s.append_log(ctx.now, ctx.caller, "upgrade", summary, &[]);
}

pub fn status(s: &State, ctx: &Ctx) -> Status {
    Status {
        version: VERSION.into(),
        environment: s.environment().into(),
        test_mode: s.test_mode(),
        verifier: ctx.canister,
        crypto_impl: crate::crypto::IMPL.into(),
        documents: s.doc_tree.get().tree.size(),
        trust_anchors: s.anchors.len(),
        max_attempts: MAX_ATTEMPTS,
    }
}

pub fn log_entry(s: &State, seq: u64) -> LogEntry {
    let e = s.log.get(&seq).expect("a log entry that was just written, or is being listed");
    LogEntry { seq, at: e.at_ns, by: e.by, kind: e.kind, summary: e.summary, proposal_sha256: e.sha256 }
}

pub fn change_log(s: &State, start: u64, limit: u32) -> Vec<LogEntry> {
    let end = start.saturating_add(limit.min(MAX_PAGE_LOG).into()).min(s.log.len());
    (start..end).map(|seq| log_entry(s, seq)).collect()
}

pub fn metrics(s: &State) -> Vec<Metric> {
    s.metrics
        .iter()
        .map(|e| {
            let row = e.value();
            Metric {
                method: e.key().clone(),
                calls: row.calls,
                last_instructions: row.last_instructions,
                max_instructions: row.max_instructions,
            }
        })
        .collect()
}

// ---- who may ask -------------------------------------------------------------------------------------------------

pub fn requesters(s: &State) -> Vec<Principal> {
    s.requesters.iter().map(|e| *e.key()).collect()
}

/// Refuses unless `caller` may create requests.
pub fn check_requester(s: &State, caller: &Principal) -> ApiResult<()> {
    if *caller == Principal::anonymous() {
        return Err("the anonymous principal cannot create requests".into());
    }
    if !s.requesters.contains_key(caller) {
        return Err(format!(
            "{caller} is not an allowed requester of this registry; the controllers add requesters, and the \
             `requesters` query lists them"
        ));
    }
    Ok(())
}

pub fn add_requester(s: &mut State, ctx: &Ctx, requester: Principal) -> ApiResult<LogEntry> {
    if !is_authorised(ctx, "add_requester") {
        return Err("not authorised: only controllers may change the allowed requesters".into());
    }
    insert_requester(s, ctx, requester)
}

fn insert_requester(s: &mut State, ctx: &Ctx, requester: Principal) -> ApiResult<LogEntry> {
    if requester == Principal::anonymous() || requester == Principal::management_canister() {
        return Err("the anonymous principal cannot be a requester".into());
    }
    if s.requesters.contains_key(&requester) {
        return Err(format!("{requester} is already an allowed requester"));
    }
    if s.requesters.len() >= MAX_REQUESTERS {
        return Err(format!("at most {MAX_REQUESTERS} requesters"));
    }
    s.requesters.insert(requester, ());
    let seq = s.append_log(ctx.now, ctx.caller, "requester_add", format!("requester {requester} added"), &[]);
    Ok(log_entry(s, seq))
}

/// Open requests of a removed requester stay stored but can no longer be registered for or answered.
pub fn remove_requester(s: &mut State, ctx: &Ctx, requester: Principal) -> ApiResult<LogEntry> {
    if !is_authorised(ctx, "remove_requester") {
        return Err("not authorised: only controllers may change the allowed requesters".into());
    }
    if s.requesters.remove(&requester).is_none() {
        return Err(format!("{requester} is not an allowed requester"));
    }
    let seq = s.append_log(ctx.now, ctx.caller, "requester_remove", format!("requester {requester} removed"), &[]);
    Ok(log_entry(s, seq))
}

/// Removing a requester stops everything that spends cycles on its requests, including those already open.
fn require_allowed_requester(s: &State, request: &Request) -> ApiResult<()> {
    if s.requesters.contains_key(&request.requester) {
        Ok(())
    } else {
        Err("the requester of this request is no longer allowed".into())
    }
}

// ---- requests ----------------------------------------------------------------------------------------------------

/// The checks before the nonce is drawn. Counts the request against the requester's rate.
pub fn begin_create_request(s: &mut State, ctx: &Ctx, spec: &RequestSpec) -> ApiResult<()> {
    check_requester(s, &ctx.caller)?;
    if spec.scope.is_empty() || spec.scope.len() > MAX_SCOPE_BYTES {
        return Err(format!("scope must be 1 to {MAX_SCOPE_BYTES} bytes"));
    }
    if spec.mask & !MASK_ALL != 0 {
        return Err("unknown mask bits; v1 knows 1 nationality, 2 age, 4 not expired, 8 require aa_fresh".into());
    }
    if spec.mask & MASK_AGE != 0 {
        if !(1..=MAX_AGE).contains(&spec.min_age) {
            return Err(format!("min_age must be 1 to {MAX_AGE} when age is asked"));
        }
    } else if spec.min_age != 0 {
        return Err("min_age must be 0 when age is not asked".into());
    }
    if spec.expires_at_ns <= ctx.now || spec.expires_at_ns > ctx.now + MAX_TTL_NS {
        return Err("expires_at_ns must be in the future and at most 24 hours ahead".into());
    }
    if let Some(url) = &spec.return_url {
        return_url::check(url)?;
    }
    let (window_start, count) = match s.rates.get(&ctx.caller) {
        Some((start, count)) if ctx.now < start + REQUEST_RATE_WINDOW_NS => (start, count),
        _ => (ctx.now, 0),
    };
    if count >= REQUEST_RATE_MAX {
        return Err(format!("rate limit: at most {REQUEST_RATE_MAX} requests per minute per requester"));
    }
    s.rates.insert(ctx.caller, (window_start, count + 1));
    Ok(())
}

/// After raw_rand: store the request with its nonce, binding and identifiers. Returns the request id.
pub fn finish_create_request(s: &mut State, ctx: &Ctx, spec: &RequestSpec, rand: &[u8]) -> ApiResult<u64> {
    if rand.len() != 32 {
        return Err(format!("raw_rand returned {} bytes", rand.len()));
    }
    if spec.expires_at_ns <= ctx.now {
        return Err("the request expired while it was being created".into());
    }
    let nonce = sha256(&[b"ipp/v1/nonce", rand]);
    let mut seed = sha256(&[b"ipp/v1/request-id", rand]);
    let id_of = |seed: &[u8; 32]| u64::from_be_bytes(seed[..8].try_into().expect("8 bytes")) & ((1 << 63) - 1);
    let mut id = id_of(&seed);
    while id == 0 || s.requests.contains_key(&id) {
        seed = sha256(&[&seed]);
        id = id_of(&seed);
    }
    let (registry, requester) = (ctx.canister.as_slice(), ctx.caller.as_slice());
    let scope_id = request::scope_id(registry, requester, &spec.scope);
    let query_hash = request::query_hash(spec.mask, spec.min_age);
    let binding = request::binding(&Binding {
        registry,
        request_id: id,
        nonce: &nonce,
        scope_id: &scope_id,
        requester,
        expires_at_ns: spec.expires_at_ns,
        query_hash: &query_hash,
    });
    s.requests.insert(
        id,
        Request {
            requester: ctx.caller,
            scope: spec.scope.clone(),
            mask: spec.mask,
            min_age: spec.min_age,
            expires_at_ns: spec.expires_at_ns,
            created_at_ns: ctx.now,
            nonce: bytes(&nonce),
            scope_id: bytes(&scope_id),
            query_hash: bytes(&query_hash),
            binding: bytes(&binding),
            state: RequestState::Open,
            attempts: 0,
            registrations: 0,
            return_url: spec.return_url.clone(),
        },
    );
    s.expiry.insert((spec.expires_at_ns, id), ());
    delete_long_expired(s, ctx.now);
    Ok(id)
}

/// Delete up to GC_PER_CALL requests (and results) that expired more than RETENTION_NS ago. Nullifiers stay.
fn delete_long_expired(s: &mut State, now: u64) {
    let due: Vec<(u64, u64)> = s
        .expiry
        .iter()
        .map(|e| *e.key())
        .take_while(|(expires_at, _)| expires_at + RETENTION_NS < now)
        .take(GC_PER_CALL)
        .collect();
    for key in due {
        s.requests.remove(&key.1);
        s.results.remove(&key.1);
        s.expiry.remove(&key);
    }
}

fn status_of(s: &State, id: u64, request: &Request, now: u64) -> RequestStatus {
    match request.state {
        RequestState::Verified => match s.results.get(&id) {
            Some(result) if result.superseded_by.is_some() => RequestStatus::Superseded,
            _ => RequestStatus::Verified,
        },
        RequestState::Open if now > request.expires_at_ns => RequestStatus::Expired,
        RequestState::Open => RequestStatus::Open,
        RequestState::Failed => RequestStatus::Failed,
    }
}

fn stored_request(s: &State, id: u64) -> Option<Request> {
    valid_request_id(id).then(|| s.requests.get(&id)).flatten()
}

fn binding_of(request: &Request) -> [u8; 32] {
    request.binding.as_slice().try_into().expect("a stored binding is 32 bytes")
}

/// What the phone needs to build the proof.
pub fn request_info(s: &State, ctx: &Ctx, id: u64) -> Option<RequestInfo> {
    let r = stored_request(s, id)?;
    Some(RequestInfo {
        request_id: id,
        registry: ctx.canister,
        requester: r.requester,
        status: status_of(s, id, &r, ctx.now),
        aa_challenge: bytes(&request::aa_challenge(&binding_of(&r))),
        scope: r.scope,
        scope_id: r.scope_id,
        mask: r.mask,
        min_age: r.min_age,
        expires_at_ns: r.expires_at_ns,
        created_at_ns: r.created_at_ns,
        nonce: r.nonce,
        query_hash: r.query_hash,
        binding: r.binding,
        attempts: r.attempts,
        max_attempts: MAX_ATTEMPTS,
        environment: s.environment().into(),
        return_url: r.return_url,
    })
}

fn verified_view(s: &State, id: u64, result: &StoredResult) -> Verified {
    Verified {
        request_id: id,
        nullifier: result.nullifier.clone(),
        nationality: result.nationality.clone(),
        age_over: result.age_over,
        expiry_checked: result.expiry_checked,
        chip_auth: chip_auth(result.chip_auth),
        verified_at_ns: result.verified_at_ns,
        environment: s.environment().into(),
    }
}

/// The answer to a request, for its requester only (it holds the disclosed facts).
pub fn result(s: &State, ctx: &Ctx, id: u64) -> Option<RequestResult> {
    let r = stored_request(s, id).filter(|r| r.requester == ctx.caller)?;
    let stored = s.results.get(&id);
    Some(RequestResult {
        request_id: id,
        status: status_of(s, id, &r, ctx.now),
        verified: stored.as_ref().map(|v| verified_view(s, id, v)),
        superseded_by: stored.and_then(|v| v.superseded_by),
        environment: s.environment().into(),
    })
}

// ---- submit_proof ------------------------------------------------------------------------------------------------

/// `current_date` (YYYYMMDD) is the UTC date of `now`, or the neighbouring date within DATE_GRACE_NS of midnight. Age
/// and expiry are judged on that date, so a wider window would pass "age >= N" a day early.
pub fn date_accepted(current_date: &Word, now: u64) -> bool {
    let Some(day) = small(current_date).and_then(dates::day_of_yyyymmdd) else { return false };
    let (today, into) = (dates::utc_day(now), now % dates::NS_PER_DAY);
    day == today || (day == today - 1 && into < DATE_GRACE_NS) || (day == today + 1 && into >= dates::NS_PER_DAY - DATE_GRACE_NS)
}

/// A proof that passed every check that needs no verification.
pub struct SubmitTicket {
    request_id: u64,
    nullifier_key: [u8; 64],
    inputs: RequestInputs,
    chip_auth: u8,
}

/// Every check of protocol section 5 that needs no verification. Only reads.
pub fn check_submit(s: &State, ctx: &Ctx, id: u64, proof: &Proof) -> ApiResult<SubmitTicket> {
    let r = stored_request(s, id).ok_or("unknown request")?;
    match r.state {
        RequestState::Verified => return Err("this request has already been answered".into()),
        RequestState::Failed => return Err(format!("this request failed: {MAX_ATTEMPTS} proofs were rejected")),
        RequestState::Open => {}
    }
    if ctx.now > r.expires_at_ns {
        return Err("this request has expired".into());
    }
    require_allowed_requester(s, &r)?;
    if !valid_circuit_id(&proof.circuit_id) || !proof.circuit_id.starts_with(REQUEST_PREFIX) {
        return Err("circuit_id must be a request circuit (request_...)".into());
    }
    if proof.proof.is_empty() || proof.proof.len() > MAX_PROOF_BYTES {
        return Err("proof size out of range".into());
    }
    let x = public_inputs::parse_request(&proof.circuit_id, &proof.public_inputs).map_err(|e| format!("public inputs: {e}"))?;
    if !s.doc_tree.get().recent_roots.contains(&x.tree_root) {
        return Err(format!("tree_root is not one of the last {RECENT_ROOTS} document tree roots"));
    }
    if x.scope_id[..] != r.scope_id[..] {
        return Err("scope_id does not match the request".into());
    }
    if (x.binding_hi, x.binding_lo) != request::binding_words(&binding_of(&r)) {
        return Err("binding does not match the request".into());
    }
    if !date_accepted(&x.current_date, ctx.now) {
        return Err("current_date must be the registry's UTC date (the day before until 00:10, the day after from 23:50)".into());
    }
    if x.mask != word_of_u64(r.mask.into()) {
        return Err("mask does not match the request".into());
    }
    if x.min_age != word_of_u64(r.min_age.into()) {
        return Err("min_age does not match the request".into());
    }
    let chip = match small(&x.chip_auth) {
        Some(value @ 0..=2) => value as u8,
        _ => return Err("chip_auth must be 0, 1 or 2".into()),
    };
    if r.mask & MASK_REQUIRE_AA != 0 && chip_auth(chip) != ChipAuth::aa_fresh {
        return Err("the request requires Active Authentication (aa_fresh)".into());
    }
    if r.mask & MASK_NATIONALITY != 0 {
        if nationality_text(&x.nationality).is_none() {
            return Err("nationality is not a 3-letter code".into());
        }
    } else if x.nationality != [0; 32] {
        return Err("nationality must be 0 when it is not asked".into());
    }
    let mut nullifier_key = [0; 64];
    nullifier_key[..32].copy_from_slice(&x.scope_id);
    nullifier_key[32..].copy_from_slice(&x.nullifier);
    if let Some(prior) = s.nullifiers.get(&nullifier_key) {
        if chip_auth_rank(chip) <= chip_auth_rank(prior.chip_auth) {
            return Err("this document has already answered a request in this scope (nullifier used)".into());
        }
    }
    Ok(SubmitTicket { request_id: id, nullifier_key, inputs: x, chip_auth: chip })
}

/// Records the verifier's verdict on a checked proof. The attempt counts either way; after MAX_ATTEMPTS rejected
/// proofs the request is closed.
pub fn finish_submit(s: &mut State, ctx: &Ctx, t: SubmitTicket, verdict: Result<(), String>) -> ApiResult<Verified> {
    let id = t.request_id;
    let mut r = s.requests.get(&id).expect("the request the ticket was made for");
    r.attempts += 1;
    if let Err(reason) = verdict {
        let closed = r.attempts >= MAX_ATTEMPTS;
        if closed {
            r.state = RequestState::Failed;
        }
        s.requests.insert(id, r);
        let end = if closed { "; the request has failed (no more attempts)" } else { "" };
        return Err(format!("proof rejected by the verifier: {reason}{end}"));
    }
    // an aa_fresh proof takes the nullifier over from a weaker one (check_submit refused anything else)
    if let Some(prior) = s.nullifiers.get(&t.nullifier_key) {
        if let Some(mut old) = s.results.get(&prior.request_id) {
            old.superseded_by = Some(id);
            s.results.insert(prior.request_id, old);
        }
    }
    s.nullifiers.insert(t.nullifier_key, NullifierUse { request_id: id, chip_auth: t.chip_auth, at_ns: ctx.now });
    let stored = StoredResult {
        nullifier: bytes(&t.inputs.nullifier),
        nationality: if r.mask & MASK_NATIONALITY != 0 { nationality_text(&t.inputs.nationality) } else { None },
        age_over: (r.mask & MASK_AGE != 0).then_some(r.min_age),
        expiry_checked: r.mask & MASK_NOT_EXPIRED != 0,
        chip_auth: t.chip_auth,
        verified_at_ns: ctx.now,
        superseded_by: None,
    };
    let verified = verified_view(s, id, &stored);
    s.results.insert(id, stored);
    r.state = RequestState::Verified;
    s.requests.insert(id, r);
    Ok(verified)
}

// ---- the document tree and register_document ---------------------------------------------------------------------

pub fn document_tree(s: &State) -> TreeInfo {
    let stored = s.doc_tree.get();
    let root = stored.recent_roots.last().copied().unwrap_or_else(|| crate::crypto::poseidon2::word(stored.tree.root()));
    TreeInfo {
        size: stored.tree.size(),
        root: bytes(&root),
        recent_roots: stored.recent_roots.iter().map(|r| bytes(r)).collect(),
    }
}

pub fn leaves(s: &State, start: u64, limit: u32) -> Vec<ByteBuf> {
    s.leaves.range(start..).take(limit.min(MAX_PAGE_LEAVES) as usize).map(|e| bytes(&e.value())).collect()
}

/// (tokens in millionths, the time it was last refilled), refilled up to `now`.
fn bucket(s: &State, now: u64) -> (i64, u64) {
    let full = REGISTRATION_BUCKET * TOKEN;
    let (mut tokens, mut refilled_at) = s.config.get().registration_bucket.unwrap_or((full, now));
    let gained = (now.saturating_sub(refilled_at) as i128 * TOKEN as i128 / REGISTRATION_REFILL_NS as i128) as i64;
    if gained > 0 {
        tokens = full.min(tokens.saturating_add(gained));
        refilled_at += (gained as i128 * REGISTRATION_REFILL_NS as i128 / TOKEN as i128) as u64;
    }
    if tokens == full {
        refilled_at = now;
    }
    (tokens, refilled_at)
}

/// Take tokens from the bucket, which goes at most one full bucket into debt.
fn charge(s: &mut State, now: u64, tokens: i64) {
    let (level, refilled_at) = bucket(s, now);
    let full = REGISTRATION_BUCKET * TOKEN;
    let level = (level - tokens * TOKEN).clamp(-full, full);
    s.update_config(|c| c.registration_bucket = Some((level, refilled_at)));
}

/// The request a registration is for. It must be open, belong to a requester that is still allowed, and have
/// registrations left.
pub fn check_registration_request(s: &State, now: u64, id: u64) -> ApiResult<Request> {
    let r = stored_request(s, id).ok_or("unknown request")?;
    let status = status_of(s, id, &r, now);
    if status != RequestStatus::Open {
        return Err(format!("this request is {status:?}; a document can be registered only for an open request"));
    }
    require_allowed_requester(s, &r)?;
    if r.registrations >= MAX_REGISTRATIONS_PER_REQUEST {
        return Err(format!(
            "this request has already been used for {MAX_REGISTRATIONS_PER_REQUEST} registrations, the most it allows"
        ));
    }
    Ok(r)
}

/// A registration that passed every check that needs no verification.
pub struct RegisterTicket {
    request_id: u64,
    leaf: Word,
}

/// Every check of protocol section 6 that needs no verification, and the global budget of failed registrations.
/// Only reads.
pub fn check_register(s: &State, ctx: &Ctx, id: u64, proofs: &[Proof]) -> ApiResult<RegisterTicket> {
    check_registration_request(s, ctx.now, id)?;
    if proofs.len() != REGISTRATION_PREFIXES.len() {
        return Err("register_document takes 3 proofs: reg_dsc_*, reg_sod_*, reg_dg_*".into());
    }
    let mut pairs = vec![];
    for (prefix, p) in REGISTRATION_PREFIXES.iter().zip(proofs) {
        if !valid_circuit_id(&p.circuit_id) || !p.circuit_id.starts_with(prefix) {
            let shown: String = p.circuit_id.chars().take(MAX_CIRCUIT_ID).collect();
            return Err(format!("expected a {prefix}* circuit, got {shown:?}"));
        }
        if p.proof.is_empty() || p.proof.len() > MAX_PROOF_BYTES {
            return Err("proof size out of range".into());
        }
        let pair = public_inputs::parse_pair(&p.circuit_id, &p.public_inputs)
            .map_err(|e| format!("{} public inputs: {e}", p.circuit_id))?;
        pairs.push(pair);
    }
    let ([csca_root, dsc_comm_1], [sod_comm_1, sod_comm_2], [dg_comm_2, leaf]) = (pairs[0], pairs[1], pairs[2]);
    if !s.csca_roots.get().0.contains(&csca_root) {
        return Err("csca_root is not a current or recent trust-anchor root".into());
    }
    if sod_comm_1 != dsc_comm_1 {
        return Err("comm_1 of the DSC and SOD proofs differ".into());
    }
    if dg_comm_2 != sod_comm_2 {
        return Err("comm_2 of the SOD and DG proofs differ".into());
    }
    // The request circuit computes its leaf as a hash of the opening it knows, so it cannot claim an empty position;
    // the registry also refuses the empty value as a leaf.
    if leaf == [0; 32] {
        return Err("the leaf is the empty value".into());
    }
    if s.leaf_index.contains_key(&leaf) {
        return Err("this leaf is already in the document tree".into());
    }
    let tree = &s.doc_tree.get().tree;
    if tree.size() >= tree.capacity() {
        return Err("the document tree is full".into());
    }
    let (tokens, _) = bucket(s, ctx.now);
    if tokens < TOKEN {
        let wait_ns = (TOKEN - tokens) as u64 * REGISTRATION_REFILL_NS / TOKEN as u64;
        return Err(format!(
            "registration is rate-limited after too many rejected proofs; retry in {} s",
            wait_ns.div_ceil(SEC)
        ));
    }
    Ok(RegisterTicket { request_id: id, leaf })
}

/// Records the outcome of a checked registration: `failure` is the index of the proof the verifier rejected and its
/// reason. The registration counts against the request either way. On success the leaf is appended.
pub fn finish_register(
    s: &mut State,
    ctx: &Ctx,
    t: RegisterTicket,
    proofs: &[Proof],
    failure: Option<(usize, String)>,
) -> ApiResult<LeafInfo> {
    let mut r = s.requests.get(&t.request_id).expect("the request the ticket was made for");
    r.registrations += 1;
    s.requests.insert(t.request_id, r);
    if let Some((step, reason)) = failure {
        charge(s, ctx.now, step as i64 + 1); // one token per proof verified
        return Err(format!("proof {} ({}) rejected by the verifier: {reason}", step + 1, proofs[step].circuit_id));
    }
    let mut stored = s.doc_tree.get().clone();
    let leaf = field(&t.leaf).expect("public inputs are field elements");
    let index = stored.tree.insert(leaf).expect("check_register saw room in the tree");
    let root = crate::crypto::poseidon2::word(stored.tree.root());
    stored.recent_roots.push(root);
    let excess = stored.recent_roots.len().saturating_sub(RECENT_ROOTS);
    stored.recent_roots.drain(..excess);
    s.doc_tree.set(stored);
    s.leaves.insert(index, t.leaf);
    s.leaf_index.insert(t.leaf, index);
    Ok(LeafInfo { index, root: bytes(&root) })
}

/// Tokens in the registration bucket now.
#[cfg(test)]
pub fn registration_tokens(s: &State, now: u64) -> f64 {
    bucket(s, now).0 as f64 / TOKEN as f64
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
