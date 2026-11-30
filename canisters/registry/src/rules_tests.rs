//! Host tests of the rules (rules.rs, anchors.rs) over a state in its own memory, with the verifier's verdict given
//! by the test. The PocketIC tests (canisters/pocketic_tests) run the same rules inside the canister.
use candid::Principal;
use serde_bytes::ByteBuf;

use super::*;
use crate::anchors;
use crate::crypto::{csca, public_inputs::word_of_u64};
use crate::test_support::*;

const HOUR: u64 = 3600 * SEC;
const DAY: u64 = 24 * HOUR;

fn spec(scope: &str, mask: u8, min_age: u8, expires_at_ns: u64) -> RequestSpec {
    RequestSpec { scope: scope.into(), mask, min_age, expires_at_ns, return_url: None }
}

/// create_request as lib.rs runs it, with `seed` in place of raw_rand.
fn create_as(s: &mut State, who: Principal, now: u64, scope: &str, mask: u8, min_age: u8, seed: &str) -> ApiResult<u64> {
    let (ctx, spec) = (ctx_of(who, now), spec(scope, mask, min_age, now + 300 * SEC));
    begin_create_request(s, &ctx, &spec)?;
    finish_create_request(s, &ctx, &spec, &sha256(&[seed.as_bytes()]))
}

fn create(s: &mut State, scope: &str, mask: u8, min_age: u8) -> u64 {
    let seed = format!("{scope}/{}", s.requests.len());
    create_as(s, requester(), T0, scope, mask, min_age, &seed).unwrap()
}

fn word(seed: &str) -> Word {
    let mut w = sha256(&[b"ipp/test/word", seed.as_bytes()]);
    w.copy_within(..31, 1);
    w[0] = 0;
    w
}

fn proof(circuit_id: &str, words: &[Word]) -> Proof {
    Proof { circuit_id: circuit_id.into(), proof: ByteBuf::from(vec![1]), public_inputs: ByteBuf::from(words.concat()) }
}

/// The trust anchor of fixtures/synthetic-anchor-1.json applied; returns the csca_root.
fn with_anchor(s: &mut State) -> Word {
    let id = anchors::propose_update(s, &controller_ctx(), &fixture("synthetic-anchor-1.json")).unwrap();
    anchors::apply_update(s, &controller_ctx(), id).unwrap();
    anchors::csca_root(s)
}

fn registration(csca_root: Word, leaf: Word) -> Vec<Proof> {
    let (c1, c2) = (word("comm_1"), word("comm_2"));
    vec![
        proof("reg_dsc_rsa4096_sha256", &[csca_root, c1]),
        proof("reg_sod_rsa2048_sha256", &[c1, c2]),
        proof("reg_dg_sha256", &[c2, leaf]),
    ]
}

/// register_document as lib.rs runs it; `rejected` is the index of the proof the verifier rejects.
fn register_for(s: &mut State, now: u64, id: u64, proofs: &[Proof], rejected: Option<usize>) -> ApiResult<LeafInfo> {
    let ctx = ctx_of(Principal::anonymous(), now);
    let ticket = check_register(s, &ctx, id, proofs)?;
    finish_register(s, &ctx, ticket, proofs, rejected.map(|step| (step, "bad proof".to_string())))
}

/// A registration for a new request, so that every call has its own three.
fn register(s: &mut State, now: u64, leaf: &str, rejected: Option<usize>) -> ApiResult<LeafInfo> {
    let seed = format!("registration/{leaf}/{now}");
    let id = create_as(s, requester(), now, "registration", 0, 0, &seed)?;
    register_for(s, now, id, &registration(anchors::csca_root(s), word(leaf)), rejected)
}

/// A registry with one trust anchor and one registered document.
fn ready() -> State {
    let mut s = new_state(true);
    with_anchor(&mut s);
    register(&mut s, T0, "leaf-0", None).unwrap();
    s
}

/// The ten public inputs an honest prover makes for request `id`; `change` then alters them.
fn inputs(s: &State, id: u64, nullifier: &str, chip: u64, nationality: &str, change: impl FnOnce(&mut [Word; 10])) -> Proof {
    let info = request_info(s, &ctx_of(Principal::anonymous(), T0), id).unwrap();
    let mut nat = [0u8; 32];
    nat[32 - nationality.len()..].copy_from_slice(nationality.as_bytes());
    let (hi, lo) = request::binding_words(info.binding.as_slice().try_into().unwrap());
    let mut words = [
        document_tree(s).root.as_slice().try_into().unwrap(),
        info.scope_id.as_slice().try_into().unwrap(),
        hi,
        lo,
        word_of_u64(20261129),
        word_of_u64(info.mask.into()),
        word_of_u64(info.min_age.into()),
        word(&format!("nullifier/{nullifier}")),
        nat,
        word_of_u64(chip),
    ];
    change(&mut words);
    proof("request_noaa", &words)
}

/// submit_proof as lib.rs runs it, with the verifier's verdict given.
fn submit(s: &mut State, now: u64, id: u64, proof: &Proof, accepted: bool) -> ApiResult<Verified> {
    let ctx = ctx_of(Principal::anonymous(), now);
    let ticket = check_submit(s, &ctx, id, proof)?;
    finish_submit(s, &ctx, ticket, if accepted { Ok(()) } else { Err("proof rejected: bad".into()) })
}

/// An honest proof for request `id`, and the verifier's verdict on it.
fn answer(s: &mut State, now: u64, id: u64, nullifier: &str, chip: u64, nationality: &str, accepted: bool) -> ApiResult<Verified> {
    let proof = inputs(s, id, nullifier, chip, nationality, |_| ());
    submit(s, now, id, &proof, accepted)
}

fn status(s: &State, now: u64, id: u64) -> RequestStatus {
    request_info(s, &ctx_of(Principal::anonymous(), now), id).unwrap().status
}

// ---- requests ----------------------------------------------------------------------------------------------------

#[test]
fn a_request_is_created_answered_and_shown_to_its_requester_only() {
    let mut s = ready();
    let id = create(&mut s, "age-check", 7, 18);
    let info = request_info(&s, &controller_ctx(), id).unwrap();
    assert_eq!((info.status, info.requester, info.registry), (RequestStatus::Open, requester(), canister()));
    assert_eq!((info.attempts, info.max_attempts, info.environment.as_str()), (0, 5, "test"));
    assert_eq!(info.aa_challenge.as_slice(), &info.binding[..8]);
    let verified = answer(&mut s, T0 + SEC, id, "a", 0, "NLD", true).unwrap();
    assert_eq!((verified.nationality.as_deref(), verified.age_over, verified.expiry_checked), (Some("NLD"), Some(18), true));
    assert_eq!((verified.chip_auth, verified.verified_at_ns), (ChipAuth::none_unsupported, T0 + SEC));
    let seen = result(&s, &ctx_of(requester(), T0), id).unwrap();
    assert_eq!((seen.status, seen.verified, seen.superseded_by), (RequestStatus::Verified, Some(verified), None));
    assert!(result(&s, &ctx_of(principal("someone-else"), T0), id).is_none());
    assert_eq!(request_info(&s, &controller_ctx(), id).unwrap().attempts, 1);
    // what was not asked is not disclosed
    let plain = create(&mut s, "plain", 0, 0);
    let verified = answer(&mut s, T0, plain, "a", 0, "", true).unwrap();
    assert_eq!((verified.nationality, verified.age_over, verified.expiry_checked), (None, None, false));
}

#[test]
fn requests_that_make_no_sense_are_refused() {
    let mut s = new_state(true);
    let ctx = ctx_of(requester(), T0);
    for (bad, reason) in [
        (spec("", 0, 0, T0 + HOUR), "scope must be"),
        (spec(&"x".repeat(257), 0, 0, T0 + HOUR), "scope must be"),
        (spec("s", 16, 0, T0 + HOUR), "unknown mask bits"),
        (spec("s", 2, 0, T0 + HOUR), "min_age must be 1 to 150"),
        (spec("s", 2, 151, T0 + HOUR), "min_age must be 1 to 150"),
        (spec("s", 1, 18, T0 + HOUR), "min_age must be 0"),
        (spec("s", 0, 0, T0), "in the future"),
        (spec("s", 0, 0, T0 + DAY + 1), "24 hours"),
    ] {
        assert!(begin_create_request(&mut s, &ctx, &bad).unwrap_err().contains(reason), "{reason}");
    }
    begin_create_request(&mut s, &ctx, &spec(&"x".repeat(256), 2, 150, T0 + DAY)).unwrap();
    assert!(finish_create_request(&mut s, &ctx, &spec("s", 0, 0, T0 + HOUR), &[0; 31]).unwrap_err().contains("31 bytes"));
    let late = ctx_of(requester(), T0 + HOUR);
    assert!(finish_create_request(&mut s, &late, &spec("s", 0, 0, T0 + HOUR), &[0; 32]).unwrap_err().contains("expired while"));
    assert_eq!(s.requests.len(), 0);
}

#[test]
fn a_return_link_is_kept_with_the_request_and_is_not_part_of_what_a_proof_binds() {
    let with = |return_url: Option<&str>| {
        let mut s = new_state(true);
        let ctx = ctx_of(requester(), T0);
        let spec = RequestSpec { return_url: return_url.map(String::from), ..spec("s", 3, 18, T0 + HOUR) };
        begin_create_request(&mut s, &ctx, &spec).unwrap();
        let id = finish_create_request(&mut s, &ctx, &spec, &[7; 32]).unwrap();
        request_info(&s, &ctx, id).unwrap()
    };
    let (none, some) = (with(None), with(Some("https://service.example/done?r=1")));
    assert_eq!((none.return_url.as_deref(), some.return_url.as_deref()), (None, Some("https://service.example/done?r=1")));
    // the same randomness gives the same request, so every other field must be equal: the link is bound to nothing
    assert_eq!(RequestInfo { return_url: None, ..some }, none);
}

#[test]
fn a_refused_return_link_creates_nothing_and_costs_no_rate() {
    let mut s = new_state(true);
    let ctx = ctx_of(requester(), T0);
    for (url, reason) in [
        ("http://service.example/", "https://"),
        ("https://user@service.example/", "user name"),
        ("https://service.example/#x", "fragment"),
        (&format!("https://service.example/{}", "a".repeat(512)), "at most 512"),
    ] {
        let bad = RequestSpec { return_url: Some(url.into()), ..spec("s", 0, 0, T0 + HOUR) };
        assert!(begin_create_request(&mut s, &ctx, &bad).unwrap_err().contains(reason), "{url}");
    }
    assert_eq!(s.rates.len(), 0, "a refusal is not counted against the requester's 120 a minute");
}

#[test]
fn request_ids_are_63_bits_and_never_reused() {
    let mut s = new_state(true);
    // the same randomness twice (it cannot happen) still gives two requests
    let a = create_as(&mut s, requester(), T0, "s", 0, 0, "same").unwrap();
    let b = create_as(&mut s, requester(), T0, "s", 0, 0, "same").unwrap();
    assert!(a != b && a > 0 && b > 0 && a < 1 << 63 && b < 1 << 63);
    for id in [0, 1 << 63, u64::MAX, a ^ 1] {
        assert!(request_info(&s, &controller_ctx(), id).is_none());
        assert!(result(&s, &ctx_of(requester(), T0), id).is_none());
    }
}

#[test]
fn a_requester_creates_at_most_120_requests_a_minute() {
    let mut s = new_state(true);
    add_requester(&mut s, &controller_ctx(), principal("other")).unwrap();
    for i in 0..120 {
        create_as(&mut s, requester(), T0 + i, "s", 0, 0, &format!("r{i}")).unwrap();
    }
    assert!(create_as(&mut s, requester(), T0 + 59 * SEC, "s", 0, 0, "x").unwrap_err().contains("rate limit"));
    create_as(&mut s, principal("other"), T0 + 59 * SEC, "s", 0, 0, "other").unwrap();
    create_as(&mut s, requester(), T0 + 60 * SEC, "s", 0, 0, "next minute").unwrap();
}

#[test]
fn requests_are_deleted_30_days_after_they_expire_and_nullifiers_stay() {
    let mut s = ready();
    let ids: Vec<u64> = (0..6).map(|i| create(&mut s, &format!("old-{i}"), 0, 0)).collect();
    let proof = inputs(&s, ids[0], "kept", 0, "", |_| ());
    submit(&mut s, T0, ids[0], &proof, true).unwrap();
    let expired = T0 + 301 * SEC;
    assert_eq!(status(&s, expired, ids[1]), RequestStatus::Expired);
    assert!(answer(&mut s, expired, ids[1], "late", 0, "", true).unwrap_err().contains("expired"));
    // 30 days after the expiry nothing is deleted yet; just after, four per create_request
    let before = s.requests.len();
    create_as(&mut s, requester(), T0 + 300 * SEC + 30 * DAY, "new", 0, 0, "n1").unwrap();
    assert_eq!(s.requests.len(), before + 1);
    create_as(&mut s, requester(), T0 + 301 * SEC + 30 * DAY, "new", 0, 0, "n2").unwrap();
    assert_eq!(s.requests.len(), before + 2 - 4);
    create_as(&mut s, requester(), T0 + 302 * SEC + 30 * DAY, "new", 0, 0, "n3").unwrap();
    assert!(ids.iter().all(|id| !s.requests.contains_key(id)), "all six and the registration's request are gone");
    assert!(result(&s, &ctx_of(requester(), T0 + 31 * DAY), ids[0]).is_none());
    assert_eq!((s.results.len(), s.nullifiers.len()), (0, 1));
}

// ---- submit_proof ------------------------------------------------------------------------------------------------

#[test]
fn a_proof_must_carry_the_requests_own_values() {
    let mut s = ready();
    let id = create(&mut s, "age-check", 3, 18);
    let other = create(&mut s, "other-scope", 3, 18);
    let other_info = request_info(&s, &controller_ctx(), other).unwrap();
    let cases: Vec<(&str, Box<dyn Fn(&mut [Word; 10])>)> = vec![
        ("tree_root is not one of", Box::new(|w| w[0] = word("unknown root"))),
        ("scope_id does not match", Box::new(move |w| w[1] = other_info.scope_id.as_slice().try_into().unwrap())),
        ("binding does not match", Box::new(|w| w[2][31] ^= 1)),
        ("binding does not match", Box::new(|w| w[3][31] ^= 1)),
        ("current_date must be", Box::new(|w| w[4] = word_of_u64(20261126))),
        ("mask does not match", Box::new(|w| w[5] = word_of_u64(1))),
        ("min_age does not match", Box::new(|w| w[6] = word_of_u64(21))),
        ("nationality is not a 3-letter code", Box::new(|w| w[8] = [0; 32])),
        ("nationality is not a 3-letter code", Box::new(|w| w[8][29] = b'<')),
        ("chip_auth must be 0, 1 or 2", Box::new(|w| w[9] = word_of_u64(3))),
        ("chip_auth must be 0, 1 or 2", Box::new(|w| w[9][0] = 1)),
    ];
    for (reason, change) in cases {
        let changed = inputs(&s, id, "n", 0, "NLD", change);
        let e = submit(&mut s, T0, id, &changed, true).unwrap_err();
        assert!(e.contains(reason), "{reason}: {e}");
    }
    // malformed: a wrong circuit, a wrong length, a word that is not a field element, an empty or huge proof
    let good = inputs(&s, id, "n", 0, "NLD", |_| ());
    let mut cut = good.clone();
    cut.public_inputs.truncate(319);
    let mut not_field = good.clone();
    not_field.public_inputs[224..256].fill(0xff);
    let mut empty = good.clone();
    empty.proof = ByteBuf::new();
    let mut huge = good.clone();
    huge.proof = ByteBuf::from(vec![0; MAX_PROOF_BYTES + 1]);
    for (reason, bad) in [
        ("must be a request circuit", Proof { circuit_id: "reg_dg_sha256".into(), ..good.clone() }),
        ("must be a request circuit", Proof { circuit_id: "request_NOAA".into(), ..good.clone() }),
        ("public inputs: request_noaa has 10 public inputs", cut),
        ("public inputs: public input is not a field element", not_field),
        ("proof size out of range", empty),
        ("proof size out of range", huge),
    ] {
        let e = submit(&mut s, T0, id, &bad, true).unwrap_err();
        assert!(e.contains(reason), "{reason}: {e}");
    }
    assert!(submit(&mut s, T0, 12345, &good, true).unwrap_err().contains("unknown request"));
    assert_eq!(request_info(&s, &controller_ctx(), id).unwrap().attempts, 0, "nothing reached the verifier");
    // a nationality that was not asked must not be shown
    let plain = create(&mut s, "plain", 0, 0);
    assert!(answer(&mut s, T0, plain, "n", 0, "NLD", true).unwrap_err().contains("must be 0"));
    submit(&mut s, T0, id, &good, true).unwrap();
}

#[test]
fn the_date_of_a_proof_is_accepted_as_the_python_registry_accepted_it() {
    let cases = registry_python()["dates"]["date_accepted"].as_array().unwrap().clone();
    assert!(cases.len() >= 13);
    for case in cases {
        // one case is a date far beyond 64 bits, which the vector file holds as a float
        let date = case[0].as_u64().map(word_of_u64).unwrap_or([0x7f; 32]);
        assert_eq!(date_accepted(&date, case[1].as_u64().unwrap()), case[2].as_bool().unwrap(), "{case}");
    }
}

#[test]
fn five_rejected_proofs_close_a_request() {
    let mut s = ready();
    let id = create(&mut s, "vote", 0, 0);
    let proof = inputs(&s, id, "g", 0, "", |_| ());
    for attempt in 1..=5 {
        let e = submit(&mut s, T0, id, &proof, false).unwrap_err();
        assert!(e.starts_with("proof rejected by the verifier: proof rejected: bad"), "{e}");
        assert_eq!(e.contains("the request has failed"), attempt == 5, "{e}");
        assert_eq!(request_info(&s, &controller_ctx(), id).unwrap().attempts, attempt);
    }
    assert_eq!(status(&s, T0, id), RequestStatus::Failed);
    assert!(submit(&mut s, T0, id, &proof, true).unwrap_err().contains("5 proofs were rejected"));
    assert_eq!(s.nullifiers.len(), 0);
}

#[test]
fn a_document_answers_once_per_scope_unless_a_fresh_chip_proof_takes_over() {
    let mut s = ready();
    let ids: Vec<u64> = (0..5).map(|_| create(&mut s, "vote", 0, 0)).collect();
    let used = "nullifier used";
    // aa_skipped first, then the same rank is refused, aa_fresh takes over, and nothing takes over from aa_fresh
    answer(&mut s, T0, ids[0], "doc", 2, "", true).unwrap();
    assert!(answer(&mut s, T0, ids[1], "doc", 0, "", true).unwrap_err().contains(used));
    assert!(answer(&mut s, T0, ids[1], "doc", 2, "", true).unwrap_err().contains(used));
    let fresh = answer(&mut s, T0, ids[2], "doc", 1, "", true).unwrap();
    assert_eq!(fresh.chip_auth, ChipAuth::aa_fresh);
    let old = result(&s, &ctx_of(requester(), T0), ids[0]).unwrap();
    assert_eq!((old.status, old.superseded_by), (RequestStatus::Superseded, Some(ids[2])));
    assert!(old.verified.is_some(), "the old answer stays readable");
    for chip in [0, 1, 2] {
        assert!(answer(&mut s, T0, ids[3], "doc", chip, "", true).unwrap_err().contains(used));
    }
    // another scope is another identifier; a request that demands aa_fresh refuses the others
    let forum = create(&mut s, "forum", 0, 0);
    answer(&mut s, T0, forum, "doc", 0, "", true).unwrap();
    let strict = create(&mut s, "strict", 8, 0);
    for chip in [0, 2] {
        let e = answer(&mut s, T0, strict, "z", chip, "", true).unwrap_err();
        assert!(e.contains("Active Authentication"), "{e}");
    }
    answer(&mut s, T0, strict, "z", 1, "", true).unwrap();
}

// ---- register_document -------------------------------------------------------------------------------------------

#[test]
fn a_registration_appends_the_leaf_and_keeps_the_last_64_roots() {
    let mut s = new_state(true);
    with_anchor(&mut s);
    assert_eq!(document_tree(&s).recent_roots.len(), 0);
    let mut expected = crate::crypto::merkle::IncrementalTree::new(24);
    for i in 0..70 {
        let info = register(&mut s, T0, &format!("leaf-{i}"), None).unwrap();
        expected.insert(field(&word(&format!("leaf-{i}"))).unwrap());
        assert_eq!((info.index, info.root.as_slice()), (i, &crate::crypto::poseidon2::word(expected.root())[..]));
    }
    let tree = document_tree(&s);
    assert_eq!((tree.size, tree.recent_roots.len()), (70, RECENT_ROOTS));
    assert_eq!(tree.recent_roots.last(), Some(&tree.root));
    assert_eq!(leaves(&s, 68, 10), vec![bytes(&word("leaf-68")), bytes(&word("leaf-69"))]);
    assert_eq!(leaves(&s, 0, 100_000).len(), 70);
    // a proof against a root older than the last 64 is refused
    let id = create(&mut s, "vote", 0, 0);
    let mut old_tree = crate::crypto::merkle::IncrementalTree::new(24);
    old_tree.insert(field(&word("leaf-0")).unwrap());
    let old_root = crate::crypto::poseidon2::word(old_tree.root());
    let against_old_root = inputs(&s, id, "n", 0, "", |w| w[0] = old_root);
    let e = submit(&mut s, T0, id, &against_old_root, true).unwrap_err();
    assert!(e.contains("tree_root is not one of the last 64"), "{e}");
}

#[test]
fn registrations_that_cannot_be_right_never_reach_the_verifier() {
    let mut s = new_state(true);
    let root = with_anchor(&mut s);
    let id = create(&mut s, "r", 0, 0);
    let good = registration(root, word("doc"));
    let with = |step: usize, words: [Word; 2]| {
        let mut proofs = good.clone();
        proofs[step] = proof(&good[step].circuit_id, &words);
        proofs
    };
    let mut wrong_circuit = good.clone();
    wrong_circuit.swap(0, 1);
    let mut short = good.clone();
    short[2].public_inputs.truncate(63);
    for (reason, proofs) in [
        ("takes 3 proofs", good[..2].to_vec()),
        ("expected a reg_dsc_* circuit, got \"reg_sod_rsa2048_sha256\"", wrong_circuit),
        ("reg_dg_sha256 public inputs: reg_dg_sha256 has 2 public inputs", short),
        ("csca_root is not a current or recent", with(0, [word("no root"), word("comm_1")])),
        ("comm_1 of the DSC and SOD proofs differ", with(1, [word("other"), word("comm_2")])),
        ("comm_2 of the SOD and DG proofs differ", with(2, [word("other"), word("doc")])),
        ("the leaf is the empty value", with(2, [word("comm_2"), [0; 32]])),
    ] {
        let e = register_for(&mut s, T0, id, &proofs, None).unwrap_err();
        assert!(e.contains(reason), "{reason}: {e}");
    }
    assert_eq!(s.requests.get(&id).unwrap().registrations, 0, "a refusal before the verifier does not count");
    register_for(&mut s, T0, id, &good, None).unwrap();
    assert!(register_for(&mut s, T0, id, &good, None).unwrap_err().contains("already in the document tree"));
    assert_eq!(s.requests.get(&id).unwrap().registrations, 1);
}

#[test]
fn rejected_registrations_drain_a_bucket_shared_by_everyone() {
    let mut s = new_state(true);
    with_anchor(&mut s);
    assert_eq!(registration_tokens(&s, T0), 30.0);
    // a success costs nothing; a rejection costs one token per proof that was verified
    register(&mut s, T0, "good", None).unwrap();
    assert_eq!(registration_tokens(&s, T0), 30.0);
    assert!(register(&mut s, T0, "bad-0", Some(0)).unwrap_err().starts_with("proof 1 (reg_dsc_rsa4096_sha256) rejected by the verifier: bad proof"));
    assert_eq!(registration_tokens(&s, T0), 29.0);
    assert!(register(&mut s, T0, "bad-2", Some(2)).unwrap_err().starts_with("proof 3 (reg_dg_sha256)"));
    assert_eq!(registration_tokens(&s, T0), 26.0);
    // one token comes back every 12 s, up to 30
    assert_eq!(registration_tokens(&s, T0 + 24 * SEC), 28.0);
    assert_eq!(registration_tokens(&s, T0 + HOUR), 30.0);
    for i in 0..26 {
        register(&mut s, T0, &format!("drain-{i}"), Some(0)).unwrap_err();
    }
    assert_eq!(registration_tokens(&s, T0), 0.0);
    let e = register(&mut s, T0, "honest", None).unwrap_err();
    assert!(e.contains("rate-limited") && e.contains("retry in 12 s"), "{e}");
    // 11/12 of a token is there after 11 s; the wait is rounded up from the millionths of a token
    assert!(register(&mut s, T0 + 11 * SEC, "honest", None).unwrap_err().contains("retry in 2 s"));
    register(&mut s, T0 + 12 * SEC, "honest", None).unwrap();
    // the last token can be overdrawn by a late rejection, but only by what one registration verifies
    register(&mut s, T0 + 12 * SEC, "late", Some(2)).unwrap_err();
    assert_eq!(registration_tokens(&s, T0 + 12 * SEC), -2.0);
    assert!(register(&mut s, T0 + 12 * SEC, "honest-2", None).unwrap_err().contains("retry in 36 s"));
}

#[test]
fn a_request_takes_three_registrations_and_must_be_open_and_its_requester_allowed() {
    let mut s = ready();
    let root = anchors::csca_root(&s);
    let id = create(&mut s, "r", 0, 0);
    assert!(register_for(&mut s, T0, id, &registration(root, word("a")), Some(1)).is_err());
    register_for(&mut s, T0, id, &registration(root, word("b")), None).unwrap();
    register_for(&mut s, T0, id, &registration(root, word("c")), None).unwrap();
    let e = register_for(&mut s, T0, id, &registration(root, word("d")), None).unwrap_err();
    assert!(e.contains("3 registrations"), "{e}");
    assert_eq!(status(&s, T0, id), RequestStatus::Open, "registering does not answer the request");

    let answered = create(&mut s, "answered", 0, 0);
    answer(&mut s, T0, answered, "x", 0, "", true).unwrap();
    let open = create(&mut s, "open", 0, 0);
    let late = T0 + 301 * SEC;
    for (id, now, reason) in [(12345, T0, "unknown request"), (0, T0, "unknown request"), (answered, T0, "Verified"), (open, late, "Expired")] {
        let e = check_registration_request(&s, now, id).unwrap_err();
        assert!(e.contains(reason), "{reason}: {e}");
    }
    // removing the requester stops its open request; adding it back revives it
    remove_requester(&mut s, &controller_ctx(), requester()).unwrap();
    let proof = inputs(&s, open, "y", 0, "", |_| ());
    assert!(register_for(&mut s, T0, open, &registration(root, word("e")), None).unwrap_err().contains("no longer allowed"));
    assert!(submit(&mut s, T0, open, &proof, true).unwrap_err().contains("no longer allowed"));
    assert_eq!(status(&s, T0, open), RequestStatus::Open);
    assert!(result(&s, &ctx_of(requester(), T0), answered).unwrap().verified.is_some());
    add_requester(&mut s, &controller_ctx(), requester()).unwrap();
    register_for(&mut s, T0, open, &registration(root, word("e")), None).unwrap();
    submit(&mut s, T0, open, &proof, true).unwrap();
}

// ---- who may ask -------------------------------------------------------------------------------------------------

#[test]
fn the_allowlist_is_changed_by_controllers_only_and_holds_1000() {
    let mut s = State::open(Default::default());
    install(&mut s, &controller_ctx(), &InitArgs { test_mode: false, requesters: vec![] }).unwrap();
    let stranger = ctx_of(principal("stranger"), T0);
    assert!(create_as(&mut s, requester(), T0, "s", 0, 0, "x").unwrap_err().contains("not an allowed requester"));
    assert!(create_as(&mut s, Principal::anonymous(), T0, "s", 0, 0, "x").unwrap_err().contains("anonymous"));
    assert!(add_requester(&mut s, &stranger, requester()).unwrap_err().contains("not authorised"));
    assert!(remove_requester(&mut s, &stranger, requester()).unwrap_err().contains("not authorised"));
    for refused in [Principal::anonymous(), Principal::management_canister()] {
        assert!(add_requester(&mut s, &controller_ctx(), refused).unwrap_err().contains("cannot be a requester"));
    }
    let entry = add_requester(&mut s, &controller_ctx(), requester()).unwrap();
    assert_eq!((entry.seq, entry.kind.as_str()), (1, "requester_add"));
    assert_eq!(entry.summary, format!("requester {} added", requester()));
    assert!(add_requester(&mut s, &controller_ctx(), requester()).unwrap_err().contains("already an allowed"));
    assert!(remove_requester(&mut s, &controller_ctx(), principal("nobody")).unwrap_err().contains("is not an allowed"));
    for i in 1..1000 {
        add_requester(&mut s, &controller_ctx(), principal(&format!("requester-{i}"))).unwrap();
    }
    assert!(add_requester(&mut s, &controller_ctx(), principal("one-more")).unwrap_err().contains("at most 1000"));
    assert_eq!((requesters(&s).len(), s.log.len()), (1000, 1001));
    // a list an installer gives is checked the same way
    let mut closed = State::open(Default::default());
    let args = InitArgs { test_mode: false, requesters: vec![requester(), requester()] };
    assert!(install(&mut closed, &controller_ctx(), &args).unwrap_err().contains("already an allowed"));
}

#[test]
fn principals_are_written_as_the_python_registry_wrote_them() {
    for case in registry_python()["principal_text"].as_array().unwrap() {
        assert_eq!(Principal::from_slice(&hex(&case[0])).to_text(), case[1].as_str().unwrap());
    }
}

#[test]
fn small_checks_match_the_python_registry() {
    let v = registry_python();
    for case in v["nationality_text"].as_array().unwrap() {
        let word = word_of_u64(case[0].as_u64().unwrap());
        assert_eq!(nationality_text(&word).as_deref(), case[1].as_str(), "{case}");
    }
    for case in v["circuit_ids"].as_array().unwrap() {
        assert_eq!(valid_circuit_id(case[0].as_str().unwrap()), case[1].as_bool().unwrap(), "{case}");
    }
}

// ---- trust anchors -----------------------------------------------------------------------------------------------

fn apply(s: &mut State, fixture_name: &str) -> LogEntry {
    let id = anchors::propose_update(s, &controller_ctx(), &fixture(fixture_name)).unwrap();
    anchors::apply_update(s, &controller_ctx(), id).unwrap()
}

/// The root of the tree with the leaves `csca_entries` lists: what a phone computes.
fn root_of_entries(s: &State) -> Word {
    let leaves: Vec<_> = anchors::csca_entries(s, 0, 1000).iter().map(|e| field(e.leaf.as_slice().try_into().unwrap()).unwrap()).collect();
    crate::crypto::poseidon2::word(csca::root(&leaves).unwrap())
}

#[test]
fn trust_anchors_change_by_proposals_and_the_roots_are_the_ones_crypto_py_computed() {
    let mut s = new_state(true);
    let expected = serde_json::from_str::<serde_json::Value>(&fixture("pocketic-vectors.json")).unwrap();
    let root = |name: &str| hex(&expected["csca_roots_after"][name]);
    let empty_root = anchors::csca_root(&s);
    assert_eq!(empty_root.to_vec(), hex(&crypto_py()["csca_root"][0]["root"]));

    let stranger = ctx_of(principal("stranger"), T0);
    let text = fixture("synthetic-anchor-1.json");
    assert!(anchors::propose_update(&mut s, &stranger, &text).unwrap_err().contains("not authorised"));
    let id = anchors::propose_update(&mut s, &controller_ctx(), &text).unwrap();
    assert_eq!(anchors::proposal(&s, id).unwrap().status, "pending");
    assert!(anchors::apply_update(&mut s, &stranger, id).unwrap_err().contains("not authorised"));
    assert_eq!(anchors::csca_root(&s), empty_root, "a pending proposal changes nothing");
    let entry = anchors::apply_update(&mut s, &controller_ctx(), id).unwrap();
    assert_eq!(entry.kind, "csca_update");
    assert_eq!(entry.proposal_sha256.to_vec(), sha256(&[text.as_bytes()]));
    assert!(entry.summary.starts_with("proposal 1 applied: added 1, removed 0; 1 trust anchors, 1 leaves; csca_root "), "{}", entry.summary);
    assert!(anchors::apply_update(&mut s, &controller_ctx(), id).unwrap_err().contains("proposal 1 is applied"));
    assert!(anchors::apply_update(&mut s, &controller_ctx(), 99).unwrap_err().contains("unknown proposal"));
    let info = anchors::proposal(&s, id).unwrap();
    assert_eq!((info.status.as_str(), info.applied_at, info.by), ("applied", Some(T0), principal("controller")));
    assert_eq!(anchors::csca_root(&s).to_vec(), root("anchor-1"));

    // additions keep the earlier roots; the tree is in the order certificates were added
    apply(&mut s, "synthetic-anchor-2.json");
    assert_eq!(anchors::csca_root(&s).to_vec(), root("anchor-2"));
    assert_eq!(s.csca_roots.get().0.len(), 2);
    assert_eq!(root_of_entries(&s), anchors::csca_root(&s));
    let entries = anchors::csca_entries(&s, 0, 1000);
    assert_eq!(entries.iter().map(|e| (e.index, e.public_key.len())).collect::<Vec<_>>(), [(0, 256), (1, 64)]);
    assert_eq!(anchors::csca_leaves(&s), entries.iter().map(|e| e.leaf.clone()).collect::<Vec<_>>());
    let listed = anchors::trust_anchors(&s, 0, 10);
    assert_eq!(listed.len(), 2);
    assert!(listed[0].cert_sha256 < listed[1].cert_sha256, "ordered by certificate hash");
    assert_eq!(anchors::trust_anchors(&s, 1, 10), listed[1..].to_vec());
    assert_eq!((listed[0].source.as_str(), listed[0].issuing_states.clone(), listed[0].country.as_str()), ("synthetic", vec!["UTO".to_string()], "UT"));

    // a proposal that is stale is refused whole
    let again = anchors::propose_update(&mut s, &controller_ctx(), &text).unwrap();
    assert!(anchors::apply_update(&mut s, &controller_ctx(), again).unwrap_err().contains("already a trust anchor"));

    // a removal moves the later leaves up and leaves only the new root accepted
    apply(&mut s, "synthetic-remove-1.json");
    assert_eq!(anchors::csca_root(&s).to_vec(), root("remove-1"));
    assert_eq!(s.csca_roots.get().0, vec![anchors::csca_root(&s)]);
    let entries = anchors::csca_entries(&s, 0, 1000);
    assert_eq!(entries.iter().map(|e| (e.index, e.public_key.len())).collect::<Vec<_>>(), [(0, 64)]);
    assert_eq!((s.anchors.len(), s.csca_entries.len()), (1, 1));
    let stale = anchors::propose_update(&mut s, &controller_ctx(), &fixture("synthetic-remove-1.json")).unwrap();
    assert!(anchors::apply_update(&mut s, &controller_ctx(), stale).unwrap_err().contains("not a trust anchor"));
    let kinds: Vec<String> = change_log(&s, 0, 1000).into_iter().map(|e| e.kind).collect();
    assert_eq!(kinds, ["init", "requester_add", "propose", "csca_update", "propose", "csca_update", "propose", "propose", "csca_update", "propose"]);
    assert_eq!(change_log(&s, 3, 1).len(), 1);
    assert!(change_log(&s, 100, 5).is_empty());
}

#[test]
fn a_certificate_that_expired_since_it_was_proposed_is_not_applied() {
    let mut s = new_state(true);
    let id = anchors::propose_update(&mut s, &controller_ctx(), &fixture("synthetic-anchor-1.json")).unwrap();
    let ten_years_on = ctx_of(principal("controller"), T0 + 3650 * DAY);
    let e = anchors::apply_update(&mut s, &ten_years_on, id).unwrap_err();
    assert!(e.contains("has expired since it was proposed"), "{e}");
    assert_eq!(s.anchors.len(), 0);
}

#[test]
fn the_150_real_certificates_give_the_root_the_python_registry_computed() {
    let mut s = new_state(false);
    assert!(anchors::propose_update(&mut s, &controller_ctx(), &fixture("synthetic-anchor-1.json")).unwrap_err().contains("synthetic"));
    apply(&mut s, "csca-bootstrap-part1.json");
    let expected = serde_json::from_str::<serde_json::Value>(&fixture("pocketic-vectors.json")).unwrap();
    assert_eq!(anchors::csca_root(&s).to_vec(), hex(&expected["bootstrap_part1"]["csca_root"]));
    assert_eq!(root_of_entries(&s), anchors::csca_root(&s));
    assert_eq!((s.anchors.len(), s.csca_entries.len()), (150, 150));
    assert_eq!(anchors::trust_anchors(&s, 0, 1000).len(), 100, "a page holds at most 100");
    assert_eq!(anchors::csca_entries(&s, 140, 1000).len(), 10);
    let status = status_of_registry(&s);
    assert_eq!((status.environment.as_str(), status.trust_anchors, status.verifier), ("production", 150, canister()));
}

fn status_of_registry(s: &State) -> Status {
    super::status(s, &controller_ctx())
}
