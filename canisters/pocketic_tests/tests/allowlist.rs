//! Who may ask, and what a registration needs (docs/design/protocol.md section 8), against the registry canister with
//! the mock verifier: the requester allowlist and its change log, registrations tied to an open request of an allowed
//! requester, the bound on registrations per request, and a requester that is removed while its requests are open.
//!
//! A refusal can come at the door (inspect_message rejects the ingress message and nothing runs) or from the method
//! (`Err`). `Reg::create_as` and `Reg::register_for` fold both into `Err(text)`, so these tests state what the API
//! promises, not how a build reaches it.
use std::time::Duration;

use candid::{encode_one, Principal};
use ipp_pocketic_tests::{protocol::*, registry::*, *};
use serde_bytes::ByteBuf;

fn kinds(r: &Reg) -> Vec<String> {
    r.log().into_iter().map(|e| e.kind).collect()
}

/// Principals as sorted text, to compare lists whatever their order.
fn texts(ps: &[Principal]) -> Vec<String> {
    let mut v: Vec<String> = ps.iter().map(|p| p.to_text()).collect();
    v.sort();
    v
}

fn calls_of(r: &Reg, method: &str) -> u64 {
    let ms: Vec<Metric> = r.env.query(r.id, Principal::anonymous(), "metrics", ());
    ms.into_iter().find(|m| m.method == method).map(|m| m.calls).unwrap_or(0)
}

#[test]
fn a_registry_installed_without_requesters_is_closed() {
    let r = Reg::closed(false); // production mode, as an operator who passes no list
    assert!(r.requesters().is_empty());
    for who in [r.requester, principal("anyone"), r.env.controller] {
        let e = r.create_as(who, "s", 0, 0, 300).unwrap_err();
        assert!(e.contains("not an allowed requester") && e.contains(&who.to_text()), "{e}");
    }
    let e = r.create_as(Principal::anonymous(), "s", 0, 0, 300).unwrap_err();
    assert!(e.contains("anonymous"), "{e}");
    assert_eq!(kinds(&r), ["init"]);
    // the controller opens it, and the change is logged
    r.add_requester(r.env.controller, r.requester).unwrap();
    r.create("s", 0, 0, 300).unwrap();
    assert_eq!(kinds(&r), ["init", "requester_add"]);
}

#[test]
fn the_installers_list_is_allowed_and_logged() {
    let env = Env::new();
    let verifier = env.install(wasm("IPP_MOCK_VERIFIER_WASM"), candid::encode_args(()).unwrap());
    let (a, b) = (principal("requester-a"), principal("requester-b"));
    let arg = encode_one(InitArgs { verifier, test_mode: true, requesters: vec![a, b] }).unwrap();
    let id = env.install(wasm("IPP_REGISTRY_WASM"), arg);
    let listed: Vec<Principal> = env.query(id, Principal::anonymous(), "requesters", ());
    assert_eq!(texts(&listed), texts(&[a, b]));
    let log: Vec<LogEntry> = env.query(id, Principal::anonymous(), "change_log", (0u64, 100u32));
    assert_eq!(log.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["init", "requester_add", "requester_add"]);
    assert!(log.iter().all(|e| e.by == env.controller));
    assert!(log.iter().skip(1).any(|e| e.summary == format!("requester {} added", a.to_text())));
}

#[test]
fn allowlist_changes_are_controller_only_and_logged() {
    let r = Reg::new(true);
    let (stranger, newcomer) = (principal("stranger"), principal("newcomer"));
    for who in [stranger, r.requester] {
        assert!(r.add_requester(who, newcomer).unwrap_err().contains("not authorised"));
        assert!(r.remove_requester(who, r.requester).unwrap_err().contains("not authorised"));
    }
    assert_eq!(r.requesters(), vec![r.requester]);
    assert_eq!(kinds(&r), ["init", "requester_add"]);

    let added = r.add_requester(r.env.controller, newcomer).unwrap();
    assert_eq!((added.kind.as_str(), added.by), ("requester_add", r.env.controller));
    assert_eq!(added.summary, format!("requester {} added", newcomer.to_text()));
    assert_eq!(texts(&r.requesters()), texts(&[r.requester, newcomer]));
    r.create_as(newcomer, "mine", 0, 0, 300).unwrap();

    // a change that changes nothing is refused and not logged
    assert!(r.add_requester(r.env.controller, newcomer).unwrap_err().contains("already an allowed"));
    assert!(r.remove_requester(r.env.controller, stranger).unwrap_err().contains("not an allowed"));
    assert!(r.add_requester(r.env.controller, Principal::anonymous()).unwrap_err().contains("anonymous"));

    let removed = r.remove_requester(r.env.controller, newcomer).unwrap();
    assert_eq!((removed.kind.as_str(), removed.by), ("requester_remove", r.env.controller));
    assert_eq!(removed.summary, format!("requester {} removed", newcomer.to_text()));
    assert_eq!(r.requesters(), vec![r.requester]);
    let e = r.create_as(newcomer, "mine", 0, 0, 300).unwrap_err();
    assert!(e.contains("not an allowed requester"), "{e}");

    let log = r.log();
    assert_eq!(kinds(&r), ["init", "requester_add", "requester_add", "requester_remove"]);
    assert_eq!((&log[2], &log[3]), (&added, &removed));
    let page: Vec<LogEntry> = r.env.query(r.id, Principal::anonymous(), "change_log", (2u64, 2u32));
    assert_eq!(page, vec![added, removed]);
}

#[test]
fn a_call_that_would_be_refused_is_dropped_at_the_door_and_costs_nothing() {
    let r = Reg::new(true);
    let stranger = principal("stranger");
    let spec = |r: &Reg| RequestSpec { scope: "s".into(), mask: 0, min_age: 0, expires_at_ns: r.env.now_ns() + 300_000_000_000 };

    let (res, used) = r.env.update_measured::<_, ApiResult<u64>>(r.id, stranger, "create_request", (spec(&r),), &[r.id]);
    let e = res.expect_err("the ingress message is rejected: nothing ran");
    assert!(e.contains("not an allowed requester"), "{e}");
    assert_eq!(used[0], 0, "no cycles for a message that was not executed");
    assert_eq!(calls_of(&r, "create_request"), 0);

    // the same call from an allowed requester runs and is paid for
    let (res, used) = r.env.update_measured::<_, ApiResult<u64>>(r.id, r.requester, "create_request", (spec(&r),), &[r.id]);
    res.unwrap().unwrap();
    assert!(used[0] > 0);
    assert_eq!(calls_of(&r, "create_request"), 1);

    // register_document for a request that takes no more registrations is dropped too
    let rid = r.open_request();
    r.add_anchor("synthetic-anchor-1.json");
    for i in 0..3 {
        r.register_for(rid, r.registration(word_from_seed(&format!("door {i}")))).unwrap();
    }
    let (res, used) = r.env.update_measured::<_, ApiResult<LeafInfo>>(
        r.id, Principal::anonymous(), "register_document", (rid, r.registration(word_from_seed("door 3"))), &[r.id, r.verifier]);
    let e = res.expect_err("rejected at the door");
    assert!(e.contains("3 registrations"), "{e}");
    assert_eq!((used[0], used[1]), (0, 0));
    assert_eq!(calls_of(&r, "register_document"), 3);
}

#[test]
fn registration_needs_an_open_request_of_an_allowed_requester() {
    let r = ready();
    let leaf = |n: &str| r.registration(word_from_seed(n));
    assert!(r.register_for(12345, leaf("a")).unwrap_err().contains("unknown request"));
    assert!(r.register_for(0, leaf("a")).unwrap_err().contains("unknown request"));

    let expiring = r.create("expiring", 0, 0, 60).unwrap();
    let answered = r.create("answered", 0, 0, 3600).unwrap();
    r.submit(answered, request_proof(&r.inputs(answered, nul("answered"), 0, None))).unwrap();
    let failing = r.create("failing", 0, 0, 3600).unwrap();
    let mut garbage = request_proof(&r.inputs(failing, nul("failing"), 0, None));
    garbage.proof = ByteBuf::from(vec![7u8; 64]);
    for _ in 0..5 {
        r.submit(failing, garbage.clone()).unwrap_err();
    }
    r.env.advance(Duration::from_secs(61));

    let calls = r.verifier_calls();
    assert!(r.register_for(expiring, leaf("b")).unwrap_err().contains("Expired"));
    assert!(r.register_for(answered, leaf("c")).unwrap_err().contains("Verified"));
    assert!(r.register_for(failing, leaf("d")).unwrap_err().contains("Failed"));
    assert_eq!(r.verifier_calls(), calls, "refused before the verifier ran");
    assert_eq!(r.tree().size, 1, "nothing was registered");

    // an open request takes it, and registering does not change the request
    let open = r.create("open", 0, 0, 3600).unwrap();
    r.register_for(open, leaf("e")).unwrap();
    assert_eq!(r.info(open).status, RequestStatus::Open);
    assert_eq!(r.tree().size, 2);
}

#[test]
fn a_request_allows_three_registrations_and_a_failed_one_counts() {
    let r = ready();
    let rid = r.open_request();
    let mut bad = r.registration(word_from_seed("bad"));
    bad[0].proof = ByteBuf::from(vec![1u8; 32]);
    assert!(r.register_for(rid, bad).unwrap_err().contains("rejected by the verifier"));
    r.register_for(rid, r.registration(word_from_seed("one"))).unwrap();
    r.register_for(rid, r.registration(word_from_seed("two"))).unwrap();

    let calls = r.verifier_calls();
    let e = r.register_for(rid, r.registration(word_from_seed("three"))).unwrap_err();
    assert!(e.contains("3 registrations"), "{e}");
    assert_eq!(r.verifier_calls(), calls, "refused before the verifier ran");
    assert_eq!(r.tree().size, 3, "the first document and two more");
    // another request has its own three
    r.register(r.registration(word_from_seed("three"))).unwrap();

    // a refusal that needs no verifier does not use one up
    let fresh = r.open_request();
    for _ in 0..5 {
        let e = r.register_for(fresh, r.registration(word_from_seed("x"))[..2].to_vec()).unwrap_err();
        assert!(e.contains("takes 3 proofs"), "{e}");
    }
    for i in 0..3 {
        r.register_for(fresh, r.registration(word_from_seed(&format!("fresh {i}")))).unwrap();
    }
}

#[test]
fn removing_a_requester_stops_its_open_requests() {
    let r = ready();
    let other = principal("other-requester");
    r.add_requester(r.env.controller, other).unwrap();
    let open = r.create("open", 0, 0, 600).unwrap();
    let theirs = r.create_as(other, "theirs", 0, 0, 600).unwrap();
    let done = r.create("done", 0, 0, 600).unwrap();
    r.submit(done, request_proof(&r.inputs(done, nul("done"), 0, None))).unwrap();
    let pending = request_proof(&r.inputs(open, nul("open"), 0, None));

    r.remove_requester(r.env.controller, r.requester).unwrap();

    // nothing that spends cycles on its open request goes through
    let calls = r.verifier_calls();
    let e = r.register_for(open, r.registration(word_from_seed("late"))).unwrap_err();
    assert!(e.contains("no longer allowed"), "{e}");
    let e = r.submit(open, pending.clone()).unwrap_err();
    assert!(e.contains("no longer allowed"), "{e}");
    assert_eq!(r.verifier_calls(), calls);
    assert_eq!(r.info(open).attempts, 0);
    // it is still there to read, and what was answered stays readable by its requester
    assert_eq!(r.info(open).status, RequestStatus::Open);
    assert_eq!(r.result(r.requester, done).unwrap().status, RequestStatus::Verified);
    // the others are not affected
    r.register_for(theirs, r.registration(word_from_seed("theirs"))).unwrap();
    // and adding the requester back brings its open request back to life
    r.add_requester(r.env.controller, r.requester).unwrap();
    r.register_for(open, r.registration(word_from_seed("late"))).unwrap();
    r.submit(open, pending).unwrap();
}
