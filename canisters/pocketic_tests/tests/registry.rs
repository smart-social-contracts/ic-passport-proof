//! The registry canister on PocketIC, built with the mock verifier: request lifecycle, binding, replay, expiry,
//! racing submissions, a trap during verification, the attempt cap, takeover, registration and its token bucket,
//! governance and the change log, real CSCA certificates, upgrade, and the cost of each call.
use std::time::Duration;

use candid::{encode_args, encode_one, Principal};
use ipp_pocketic_tests::{protocol::*, registry::*, *};
use serde_bytes::ByteBuf;
use serde_json::json;

#[test]
fn request_lifecycle_and_cost() {
    let r = Reg::new(true);
    let v = vectors();

    // trust anchor and document tree, computed inside the canister, equal the values crypto-py computed
    let (e, cycles) = r.env.update_measured::<_, ApiResult<u64>>(
        r.id, r.env.controller, "propose_update", (fixture("synthetic-anchor-1.json"),), &[r.id]);
    let pid = e.unwrap().unwrap();
    record_measurement(json!({"canister": "registry", "call": "propose_update", "certificates": 1,
        "instructions": r.metric("propose_update").last_instructions, "cycles": cycles[0].to_string()}));
    r.apply(r.env.controller, pid).unwrap();
    assert_eq!(hexs(&r.csca_root()), v["csca_roots_after"]["anchor-1"].as_str().unwrap());
    let status: Status = r.env.query(r.id, Principal::anonymous(), "status", ());
    assert!(status.crypto_impl.starts_with("ipp_crypto"), "{}", status.crypto_impl);
    assert_eq!((status.environment.as_str(), status.test_mode, status.verifier), ("test", true, r.verifier));

    for i in 0..3 {
        let leaf = word_from_seed(&format!("pocketic-leaf-{i}"));
        let rid = r.open_request();
        let (res, cycles) = r.env.update_measured::<_, ApiResult<LeafInfo>>(
            r.id, Principal::anonymous(), "register_document", (rid, r.registration(leaf)), &[r.id]);
        let info = res.unwrap().unwrap();
        assert_eq!(info.index, i);
        assert_eq!(hexs(&info.root), v["doc_roots"][i as usize].as_str().unwrap());
        record_measurement(json!({"canister": "registry", "call": "register_document", "documents_before": i,
            "instructions": r.metric("register_document").last_instructions, "cycles": cycles[0].to_string(),
            "note": "mock verifier: without the 3 verifications"}));
    }
    let t = r.tree();
    assert_eq!(t.size, 3);
    assert_eq!(t.recent_roots.last().unwrap(), &t.root);
    let leaves: Vec<ByteBuf> = r.env.query(r.id, Principal::anonymous(), "leaves", (1u64, 5u32));
    assert_eq!(leaves.iter().map(|l| hexs(l)).collect::<Vec<_>>(), v["doc_leaves"].as_array().unwrap()[1..]
        .iter().map(|x| x.as_str().unwrap().to_string()).collect::<Vec<_>>());

    // the anonymous principal cannot create requests
    let e = r.create_as(Principal::anonymous(), "s", 2, 18, 300).unwrap_err();
    assert!(e.contains("anonymous"), "{e}");

    let (res, cycles) = r.env.update_measured::<_, ApiResult<u64>>(r.id, r.requester, "create_request",
        (RequestSpec { scope: "age-check".into(), mask: 7, min_age: 18, expires_at_ns: r.env.now_ns() + 300_000_000_000, return_url: None },),
        &[r.id]);
    let rid = res.unwrap().unwrap();
    record_measurement(json!({"canister": "registry", "call": "create_request",
        "instructions": r.metric("create_request").last_instructions, "cycles": cycles[0].to_string()}));
    let i = r.info(rid);
    assert_eq!((i.status.clone(), i.requester, i.registry, i.mask, i.min_age), (RequestStatus::Open, r.requester, r.id, 7, 18));
    assert_eq!(i.environment, "test");
    // the binding as an independent (Rust) implementation of protocol section 3 computes it
    let sid = scope_id(r.id.as_slice(), r.requester.as_slice(), "age-check");
    assert_eq!(i.scope_id.as_ref(), sid);
    let qh = query_hash(7, 18);
    assert_eq!(i.query_hash.as_ref(), qh);
    let b = binding(&BindingFields { registry: r.id.as_slice(), request_id: rid, nonce: &i.nonce, scope_id: sid,
        requester: r.requester.as_slice(), expires_at_ns: i.expires_at_ns, query_hash: qh });
    assert_eq!(i.binding.as_ref(), b);
    assert_eq!(i.aa_challenge.as_ref(), &b[..8]);
    assert_eq!(i.nonce.len(), 32);
    assert!(rid > 1000, "request ids are random");

    // request_info also works as a replicated (update) call, which the app uses for a certified answer
    let via_update: Option<RequestInfo> = r.env.update(r.id, Principal::anonymous(), "request_info", (rid,)).unwrap();
    assert_eq!(via_update.unwrap(), i);

    let inputs = r.inputs(rid, nul("a"), 0, Some("NLD"));
    let (res, cycles) = r.env.update_measured::<_, ApiResult<Verified>>(
        r.id, Principal::anonymous(), "submit_proof", (rid, request_proof(&inputs)), &[r.id]);
    let verified = res.unwrap().unwrap();
    record_measurement(json!({"canister": "registry", "call": "submit_proof",
        "instructions": r.metric("submit_proof").last_instructions, "cycles": cycles[0].to_string(),
        "note": "mock verifier: without the verification"}));
    assert_eq!(verified.nationality.as_deref(), Some("NLD"));
    assert_eq!((verified.age_over, verified.expiry_checked, verified.chip_auth), (Some(18), true, ChipAuth::none_unsupported));
    assert_eq!(verified.nullifier.as_ref(), nul("a"));
    assert_eq!(verified.environment, "test");

    let res = r.result(r.requester, rid).unwrap();
    assert_eq!(res.status, RequestStatus::Verified);
    assert_eq!(res.verified.unwrap(), verified);
    assert!(r.result(principal("someone-else"), rid).is_none(), "only the requester sees the result");
    assert_eq!(r.info(rid).status, RequestStatus::Verified);

    // a query costs the canister nothing; record what a replicated request_info costs
    let (_, cycles) = r.env.update_measured::<_, Option<RequestInfo>>(
        r.id, Principal::anonymous(), "request_info", (rid,), &[r.id]);
    record_measurement(json!({"canister": "registry", "call": "request_info (replicated)", "cycles": cycles[0].to_string()}));
}

#[test]
fn binding_rejection_for_every_field() {
    let r = ready();
    let rid = r.create("age-check", 2, 18, 300).unwrap();
    let i = r.info(rid);
    let base = BindingFields { registry: r.id.as_slice(), request_id: rid, nonce: &i.nonce,
        scope_id: i.scope_id.to_vec().try_into().unwrap(), requester: r.requester.as_slice(),
        expires_at_ns: i.expires_at_ns, query_hash: i.query_hash.to_vec().try_into().unwrap() };
    let other = principal("other");
    let another_canister = principal("another-canister");
    let zeros = [0u8; 32];
    let cases: Vec<(&str, BindingFields)> = vec![
        ("canister id", BindingFields { registry: another_canister.as_slice(), ..base_clone(&base) }),
        ("request id", BindingFields { request_id: rid ^ 1, ..base_clone(&base) }),
        ("nonce", BindingFields { nonce: &zeros, ..base_clone(&base) }),
        ("scope", BindingFields { scope_id: scope_id(r.id.as_slice(), r.requester.as_slice(), "other"), ..base_clone(&base) }),
        ("requester", BindingFields { requester: other.as_slice(), ..base_clone(&base) }),
        ("expiry", BindingFields { expires_at_ns: i.expires_at_ns + 1, ..base_clone(&base) }),
        ("query", BindingFields { query_hash: query_hash(2, 21), ..base_clone(&base) }),
    ];
    let calls = r.verifier_calls();
    for (name, f) in cases {
        let mut inputs = r.inputs(rid, nul("b"), 0, None);
        inputs.binding = binding(&f);
        let e = r.submit(rid, request_proof(&inputs)).unwrap_err();
        assert!(e.contains("binding does not match"), "{name}: {e}");
    }
    // other public inputs that must equal the request's
    let mut wrong_scope = r.inputs(rid, nul("b"), 0, None);
    wrong_scope.scope_id = scope_id(r.id.as_slice(), r.requester.as_slice(), "other");
    let mut wrong_mask = r.inputs(rid, nul("b"), 0, None);
    wrong_mask.mask = 3;
    let mut wrong_age = r.inputs(rid, nul("b"), 0, None);
    wrong_age.min_age = 21;
    let mut wrong_root = r.inputs(rid, nul("b"), 0, None);
    wrong_root.tree_root = word_from_seed("unknown root");
    let mut wrong_date = r.inputs(rid, nul("b"), 0, None);
    wrong_date.current_date = 20261126;
    for (name, inputs) in [("scope_id", wrong_scope), ("mask", wrong_mask), ("min_age", wrong_age),
        ("tree_root", wrong_root), ("current_date", wrong_date)] {
        assert!(r.submit(rid, request_proof(&inputs)).is_err(), "{name}");
    }
    assert_eq!(r.verifier_calls(), calls, "all refused before the verifier ran");
    assert_eq!(r.info(rid).attempts, 0);
    // a proof whose inputs were changed after proving is caught by the verifier
    let good = r.inputs(rid, nul("b"), 0, None);
    let mut tampered = request_proof(&good);
    let mut changed = good.clone();
    changed.nullifier = nul("c");
    tampered.public_inputs = ByteBuf::from(changed.encode());
    assert!(r.submit(rid, tampered).unwrap_err().contains("rejected by the verifier"));
    r.submit(rid, request_proof(&good)).unwrap();
}

fn base_clone<'a>(b: &BindingFields<'a>) -> BindingFields<'a> {
    BindingFields { registry: b.registry, request_id: b.request_id, nonce: b.nonce, scope_id: b.scope_id,
        requester: b.requester, expires_at_ns: b.expires_at_ns, query_hash: b.query_hash }
}

#[test]
fn replay_is_refused() {
    let r = ready();
    let a = r.create("vote", 0, 0, 300).unwrap();
    let b = r.create("vote", 0, 0, 300).unwrap();
    let pa = request_proof(&r.inputs(a, nul("doc"), 0, None));
    // same proof on another request
    assert!(r.submit(b, pa.clone()).unwrap_err().contains("binding does not match"));
    r.submit(a, pa.clone()).unwrap();
    // same proof twice
    assert!(r.submit(a, pa.clone()).unwrap_err().contains("already been answered"));
    // the same document (nullifier) on another request in the same scope
    let pb = request_proof(&r.inputs(b, nul("doc"), 0, None));
    assert!(r.submit(b, pb).unwrap_err().contains("nullifier used"));
    // in another scope it is another identifier
    let c = r.create("forum", 0, 0, 300).unwrap();
    r.submit(c, request_proof(&r.inputs(c, nul("doc"), 0, None))).unwrap();
}

#[test]
fn expiry() {
    let r = ready();
    let rid = r.create("vote", 0, 0, 60).unwrap();
    let p = request_proof(&r.inputs(rid, nul("x"), 0, None));
    r.env.advance(Duration::from_secs(61));
    assert_eq!(r.info(rid).status, RequestStatus::Expired);
    assert!(r.submit(rid, p).unwrap_err().contains("expired"));
    let e = r.create("vote", 0, 0, 25 * 3600).unwrap_err();
    assert!(e.contains("24 hours"), "{e}");
}

#[test]
fn racing_submissions_answer_once() {
    let r = ready();
    let rid = r.create("vote", 0, 0, 300).unwrap();
    let p = request_proof(&r.inputs(rid, nul("race"), 0, None));
    let arg = encode_args((rid, p)).unwrap();
    let m1 = r.env.pic.submit_call(r.id, Principal::anonymous(), "submit_proof", arg.clone()).unwrap();
    let m2 = r.env.pic.submit_call(r.id, Principal::anonymous(), "submit_proof", arg).unwrap();
    let a: ApiResult<Verified> = candid::decode_one(&r.env.pic.await_call(m1).unwrap()).unwrap();
    let b: ApiResult<Verified> = candid::decode_one(&r.env.pic.await_call(m2).unwrap()).unwrap();
    let oks = [a.is_ok(), b.is_ok()].iter().filter(|x| **x).count();
    assert_eq!(oks, 1, "{a:?} {b:?}");
    // a call is one message, so the second one finds the request answered
    let err = a.err().or(b.err()).unwrap();
    assert!(err.contains("already been answered"), "{err}");
    assert_eq!(r.info(rid).attempts, 1);
    assert_eq!(r.verifier_calls(), 4, "3 for the registration, 1 for the request");

    // two requests of one scope racing with the same nullifier
    let x = r.create("vote", 0, 0, 300).unwrap();
    let y = r.create("vote", 0, 0, 300).unwrap();
    let px = encode_args((x, request_proof(&r.inputs(x, nul("twin"), 0, None)))).unwrap();
    let py = encode_args((y, request_proof(&r.inputs(y, nul("twin"), 0, None)))).unwrap();
    let mx = r.env.pic.submit_call(r.id, Principal::anonymous(), "submit_proof", px).unwrap();
    let my = r.env.pic.submit_call(r.id, Principal::anonymous(), "submit_proof", py).unwrap();
    let a: ApiResult<Verified> = candid::decode_one(&r.env.pic.await_call(mx).unwrap()).unwrap();
    let b: ApiResult<Verified> = candid::decode_one(&r.env.pic.await_call(my).unwrap()).unwrap();
    assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|x| **x).count(), 1, "{a:?} {b:?}");
}

#[test]
fn a_trap_during_verification_changes_nothing() {
    // Verification is a function call inside submit_proof and register_document. If it traps (the mock does for the
    // proof "trap"), the IC undoes the whole call: the caller gets a reject, and nothing is counted or locked.
    let r = ready();
    let rid = r.create("vote", 0, 0, 300).unwrap();
    let inputs = r.inputs(rid, nul("t"), 0, None);
    let mut trap = request_proof(&inputs);
    trap.proof = ByteBuf::from(b"trap".to_vec());
    let calls = r.verifier_calls();
    let e = r.env.update::<_, ApiResult<Verified>>(r.id, Principal::anonymous(), "submit_proof", (rid, trap)).unwrap_err();
    assert!(e.contains("trap requested"), "{e}");
    let i = r.info(rid);
    assert_eq!((i.status, i.attempts, r.verifier_calls()), (RequestStatus::Open, 0, calls));
    r.submit(rid, request_proof(&inputs)).unwrap();
    let calls = r.verifier_calls();

    // the same for a registration: the request keeps its three registrations and the leaf can still be registered
    let open = r.open_request();
    let leaf = word_from_seed("after a trap");
    let mut proofs = r.registration(leaf);
    proofs[1].proof = ByteBuf::from(b"trap".to_vec());
    let e = r.env.update::<_, ApiResult<LeafInfo>>(r.id, Principal::anonymous(), "register_document", (open, proofs)).unwrap_err();
    assert!(e.contains("trap requested"), "{e}");
    assert_eq!((r.tree().size, r.verifier_calls()), (1, calls), "the first proof's verification is undone too");
    for i in 0..3 {
        let leaf = if i == 0 { leaf } else { word_from_seed(&format!("after a trap {i}")) };
        r.register_for(open, r.registration(leaf)).unwrap();
    }
}

#[test]
fn attempt_cap_fails_the_request() {
    let r = ready();
    let rid = r.create("vote", 0, 0, 300).unwrap();
    let mut garbage = request_proof(&r.inputs(rid, nul("g"), 0, None));
    garbage.proof = ByteBuf::from(vec![7u8; 64]);
    for _ in 0..5 {
        assert!(r.submit(rid, garbage.clone()).unwrap_err().contains("rejected by the verifier"));
    }
    assert_eq!(r.info(rid).status, RequestStatus::Failed);
    let calls = r.verifier_calls();
    assert!(r.submit(rid, request_proof(&r.inputs(rid, nul("g"), 0, None))).unwrap_err().contains("failed"));
    assert_eq!(r.verifier_calls(), calls);
}

#[test]
fn aa_fresh_takes_a_nullifier_over() {
    let r = ready();
    let ids: Vec<u64> = (0..4).map(|_| r.create("vote", 0, 0, 300).unwrap()).collect();
    let n = nul("copied");
    r.submit(ids[0], request_proof(&r.inputs(ids[0], n, 0, None))).unwrap();
    assert!(r.submit(ids[1], request_proof(&r.inputs(ids[1], n, 2, None))).unwrap_err().contains("nullifier used"));
    let v = r.submit(ids[2], request_proof(&r.inputs(ids[2], n, 1, None))).unwrap();
    assert_eq!(v.chip_auth, ChipAuth::aa_fresh);
    let old = r.result(r.requester, ids[0]).unwrap();
    assert_eq!((old.status, old.superseded_by), (RequestStatus::Superseded, Some(ids[2])));
    assert!(r.submit(ids[3], request_proof(&r.inputs(ids[3], n, 1, None))).unwrap_err().contains("nullifier used"));
    // a request that demands aa_fresh refuses the others
    let aa = r.create("aa-only", 8, 0, 300).unwrap();
    assert!(r.submit(aa, request_proof(&r.inputs(aa, nul("z"), 0, None))).unwrap_err().contains("Active Authentication"));
    r.submit(aa, request_proof(&r.inputs(aa, nul("z"), 1, None))).unwrap();
}

#[test]
fn registration_checks_and_token_bucket() {
    let r = Reg::new(true);
    r.add_anchor("synthetic-anchor-1.json");
    let leaf = word_from_seed("doc");
    let mut ps = r.registration(leaf);
    ps[1].public_inputs = ByteBuf::from([word_from_seed("other comm"), word_from_seed("c2")].concat());
    ps[1] = mock("reg_sod_rsa2048_sha256", ps[1].public_inputs.to_vec());
    assert!(r.register(ps).unwrap_err().contains("comm_1"));
    let mut wrong_root = r.registration(leaf);
    wrong_root[0] = mock("reg_dsc_rsa4096_sha256", [word_from_seed("no root"), word_from_seed("x")].concat());
    assert!(r.register(wrong_root).unwrap_err().contains("csca_root"));
    assert_eq!(r.verifier_calls(), 0);
    r.register(r.registration(leaf)).unwrap();
    assert!(r.register(r.registration(leaf)).unwrap_err().contains("already in the document tree"));

    // garbage registrations cost one verification each and drain a shared bucket of 30
    for k in 0..30 {
        let mut g = r.registration(word_from_seed(&format!("garbage {k}")));
        g[0].proof = ByteBuf::from(vec![1u8; 32]);
        assert!(r.register(g).unwrap_err().contains("rejected by the verifier"));
    }
    assert_eq!(r.verifier_calls(), 3 + 30);
    let e = r.register(r.registration(word_from_seed("honest"))).unwrap_err();
    assert!(e.contains("rate-limited"), "{e}");
    r.env.advance(Duration::from_secs(12));
    r.register(r.registration(word_from_seed("honest"))).unwrap();
}

#[test]
fn governance_is_controller_only_and_logged() {
    let r = Reg::new(true);
    let stranger = principal("stranger");
    assert_eq!(r.log().iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["init", "requester_add"]);
    assert!(r.propose(stranger, &fixture("synthetic-anchor-1.json")).unwrap_err().contains("not authorised"));
    let pid = r.propose(r.env.controller, &fixture("synthetic-anchor-1.json")).unwrap();
    assert!(r.apply(stranger, pid).unwrap_err().contains("not authorised"));
    assert!(r.apply(r.requester, pid).unwrap_err().contains("not authorised"));
    let entry = r.apply(r.env.controller, pid).unwrap();
    assert!(r.apply(r.env.controller, pid).unwrap_err().contains("applied"));
    let log = r.log();
    assert_eq!(log.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["init", "requester_add", "propose", "csca_update"]);
    assert_eq!(log[3], entry);
    assert_eq!(log[3].by, r.env.controller);
    use sha2::{Digest, Sha256};
    assert_eq!(log[3].proposal_sha256.as_ref(), Sha256::digest(fixture("synthetic-anchor-1.json").as_bytes()).as_slice());
    let page: Vec<LogEntry> = r.env.query(r.id, Principal::anonymous(), "change_log", (2u64, 1u32));
    assert_eq!(page, vec![log[2].clone()]);

    // additions keep older roots, removal keeps only the new one
    let v = vectors();
    let root1 = r.csca_root();
    r.add_anchor("synthetic-anchor-2.json");
    assert_eq!(hexs(&r.csca_root()), v["csca_roots_after"]["anchor-2"].as_str().unwrap());
    r.register(r.registration(word_from_seed("under root 2"))).unwrap();
    let mut old_root = r.registration(word_from_seed("under root 1"));
    old_root[0] = mock("reg_dsc_rsa4096_sha256", [root1.clone().try_into().unwrap(), word_from_seed("c1")].concat());
    old_root[1] = mock("reg_sod_rsa2048_sha256", [word_from_seed("c1"), word_from_seed("c2")].concat());
    old_root[2] = mock("reg_dg_sha256", [word_from_seed("c2"), word_from_seed("under root 1")].concat());
    r.register(old_root.clone()).unwrap();
    r.add_anchor("synthetic-remove-1.json");
    assert_eq!(hexs(&r.csca_root()), v["csca_roots_after"]["remove-1"].as_str().unwrap());
    old_root[2] = mock("reg_dg_sha256", [word_from_seed("c2"), word_from_seed("under root 1 again")].concat());
    assert!(r.register(old_root).unwrap_err().contains("csca_root"));

    let entries: Vec<CscaEntry> = r.env.query(r.id, Principal::anonymous(), "csca_entries", (0u64, 100u32));
    assert_eq!(entries.len(), 1);
    assert_eq!((entries[0].index, entries[0].country.as_str(), entries[0].public_key.len()), (0, "UTO", 64));
    let anchors: Vec<TrustAnchor> = r.env.query(r.id, Principal::anonymous(), "trust_anchors", (0u32, 10u32));
    assert_eq!(anchors.len(), 1);
    assert_eq!((anchors[0].source.as_str(), anchors[0].issuing_states.clone()), ("synthetic", vec!["UTO".to_string()]));
}

#[test]
fn production_mode_refuses_synthetic_anchors() {
    let r = Reg::new(false);
    let e = r.propose(r.env.controller, &fixture("synthetic-anchor-1.json")).unwrap_err();
    assert!(e.contains("synthetic"), "{e}");
    let status: Status = r.env.query(r.id, Principal::anonymous(), "status", ());
    assert_eq!((status.environment.as_str(), status.test_mode), ("production", false));
}

#[test]
fn real_certificates_one_bootstrap_part() {
    // 150 real CSCA certificates from the official master lists (a part of the bootstrap proposal)
    let r = Reg::new(false);
    let text = fixture("csca-bootstrap-part1.json");
    let (res, cycles) = r.env.update_measured::<_, ApiResult<u64>>(
        r.id, r.env.controller, "propose_update", (text.clone(),), &[r.id]);
    let pid = res.unwrap().unwrap();
    let propose = r.metric("propose_update").last_instructions;
    record_measurement(json!({"canister": "registry", "call": "propose_update", "certificates": 150,
        "proposal_bytes": text.len(), "instructions": propose, "cycles": cycles[0].to_string()}));
    let (res, cycles) = r.env.update_measured::<_, ApiResult<LogEntry>>(
        r.id, r.env.controller, "apply_update", (pid,), &[r.id]);
    res.unwrap().unwrap();
    let apply = r.metric("apply_update").last_instructions;
    record_measurement(json!({"canister": "registry", "call": "apply_update", "certificates": 150,
        "instructions": apply, "cycles": cycles[0].to_string()}));
    let v = vectors();
    assert_eq!(hexs(&r.csca_root()), v["bootstrap_part1"]["csca_root"].as_str().unwrap(),
        "ipp_crypto inside the canister computes the host's root");
    let entries: Vec<CscaEntry> = r.env.query(r.id, Principal::anonymous(), "csca_entries", (0u64, 1000u32));
    assert_eq!(entries.len(), 150);
    // in the proposal's `add` order
    let want = v["bootstrap_part1"]["fingerprints_in_order"].as_array().unwrap();
    let got: Vec<String> = [&entries[0], &entries[1], &entries[2], &entries[149]].iter().map(|e| hexs(&e.fingerprint)).collect();
    assert_eq!(got, want.iter().map(|x| x.as_str().unwrap().to_string()).collect::<Vec<_>>());
    // the tree with 150 more anchors: what a second part costs to apply
    assert!(propose < 20_000_000_000 && apply < 20_000_000_000, "within the registry's budget");
}

#[test]
fn upgrade_keeps_state() {
    let r = ready();
    let rid = r.create("vote", 2, 21, 600).unwrap();
    let done = r.create("vote", 0, 0, 600).unwrap();
    r.submit(done, request_proof(&r.inputs(done, nul("u"), 0, None))).unwrap();
    let before = (r.info(rid), r.result(r.requester, done), r.tree(), r.csca_root(), r.log());
    let entries: Vec<CscaEntry> = r.env.query(r.id, Principal::anonymous(), "csca_entries", (0u64, 100u32));

    r.env.upgrade(r.id, wasm("IPP_REGISTRY_MOCK_WASM"), encode_one(()).unwrap());

    assert_eq!(r.info(rid), before.0);
    assert_eq!(r.result(r.requester, done), before.1);
    assert_eq!(r.tree(), before.2);
    assert_eq!(r.csca_root(), before.3);
    let log = r.log();
    assert_eq!(log[..before.4.len()], before.4[..]);
    assert_eq!(log.last().unwrap().kind, "upgrade");
    let after: Vec<CscaEntry> = r.env.query(r.id, Principal::anonymous(), "csca_entries", (0u64, 100u32));
    assert_eq!(after, entries);
    let status: Status = r.env.query(r.id, Principal::anonymous(), "status", ());
    assert_eq!((status.verifier, status.test_mode), (r.verifier, true));
    assert_eq!(r.requesters(), vec![r.requester], "the allowlist survives an upgrade");
    // and it keeps working: the nullifier table survived too
    r.submit(rid, request_proof(&r.inputs(rid, nul("v"), 0, None))).unwrap();
    let again = r.create("vote", 0, 0, 600).unwrap();
    assert!(r.submit(again, request_proof(&r.inputs(again, nul("u"), 0, None))).unwrap_err().contains("nullifier used"));
    r.register(r.registration(word_from_seed("after upgrade"))).unwrap();
}

#[test]
fn the_test_double_runs_in_test_mode_only() {
    // The build with the mock verifier verifies no proof. In test mode every result says "test"; as a production
    // registry it refuses to start, so no production registry can be (re)installed with it or upgraded to it.
    let mock = wasm("IPP_REGISTRY_MOCK_WASM");
    let version = |r: &Reg| r.env.query::<_, Status>(r.id, Principal::anonymous(), "status", ()).version;
    // The IC limits how fast code is installed into one canister: some rounds pass before the second time.
    let some_rounds = |r: &Reg| (0..50).for_each(|_| r.env.pic.tick());

    let r = Reg::new(false);
    let before = (version(&r), r.log());
    assert!(!before.0.contains("mock"), "{}", before.0);
    some_rounds(&r);
    let e = r.env.pic.upgrade_canister(r.id, mock.clone(), encode_one(()).unwrap(), Some(r.env.controller)).unwrap_err();
    assert!(e.reject_message.contains("test double") && e.reject_message.contains("test mode only"), "{}", e.reject_message);
    assert_eq!((version(&r), r.log()), before, "the registry is as it was");

    let r = Reg::new(false);
    let before = (version(&r), r.log());
    some_rounds(&r);
    let production = encode_one(InitArgs { test_mode: false, requesters: vec![r.requester] }).unwrap();
    let e = r.env.pic.reinstall_canister(r.id, mock.clone(), production, Some(r.env.controller)).unwrap_err();
    assert!(e.reject_message.contains("test double"), "{}", e.reject_message);
    assert_eq!((version(&r), r.log()), before, "the registry is as it was");

    // in test mode it installs, and says what it is
    let test = Reg::new(true);
    let status: Status = test.env.query(test.id, Principal::anonymous(), "status", ());
    assert!(status.version.contains("mock-verifier: TEST DOUBLE"), "{}", status.version);
    assert_eq!((status.environment.as_str(), status.test_mode), ("test", true));
}
