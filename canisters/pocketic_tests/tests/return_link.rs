//! The return link of a request (canisters/registry/src/return_url.rs): stored, shown by `request_info`, checked, and
//! compatible with clients written before the field existed (the field is an `opt`, so neither side needs the other
//! to know it).
use candid::{CandidType, Deserialize, Principal};
use ipp_pocketic_tests::{protocol::*, registry::*, *};
use serde_bytes::ByteBuf;

const LINK: &str = "https://service.example/done?request=7";

fn create_with(r: &Reg, return_url: Option<&str>) -> ApiResult<u64> {
    let spec = RequestSpec {
        scope: "age-check".into(),
        mask: 2,
        min_age: 18,
        expires_at_ns: r.env.now_ns() + 300_000_000_000,
        return_url: return_url.map(String::from),
    };
    r.env.update(r.id, r.requester, "create_request", (spec,)).unwrap_or_else(Err)
}

/// How many requests were created: a refused one is not counted.
fn create_request_calls(r: &Reg) -> u64 {
    let ms: Vec<Metric> = r.env.query(r.id, Principal::anonymous(), "metrics", ());
    ms.into_iter().find(|m| m.method == "create_request").map_or(0, |m| m.calls)
}

#[test]
fn the_link_is_kept_shown_and_not_bound_to_the_proof() {
    let r = ready();
    let with = create_with(&r, Some(LINK)).unwrap();
    let without = create_with(&r, None).unwrap();
    assert_eq!(r.info(with).return_url.as_deref(), Some(LINK));
    assert_eq!(r.info(without).return_url, None);

    // the binding is what protocol section 3 says, computed here without the link: the proof does not depend on it
    let i = r.info(with);
    let sid = scope_id(r.id.as_slice(), r.requester.as_slice(), "age-check");
    let qh = query_hash(2, 18);
    let b = binding(&BindingFields { registry: r.id.as_slice(), request_id: with, nonce: &i.nonce, scope_id: sid,
        requester: r.requester.as_slice(), expires_at_ns: i.expires_at_ns, query_hash: qh });
    assert_eq!(i.binding.as_ref(), b);

    // a proof for it is answered as for any request, and the link is still there afterwards
    let inputs = r.inputs(with, nul("holder"), 0, None);
    r.submit(with, request_proof(&inputs)).unwrap();
    assert_eq!(r.info(with).status, RequestStatus::Verified);
    assert_eq!(r.info(with).return_url.as_deref(), Some(LINK));
    // also in the replicated answer the app reads
    let replicated: Option<RequestInfo> = r.env.update(r.id, Principal::anonymous(), "request_info", (with,)).unwrap();
    assert_eq!(replicated.unwrap().return_url.as_deref(), Some(LINK));
}

#[test]
fn a_link_that_could_mislead_is_refused_with_the_reason() {
    let r = ready();
    let before = create_request_calls(&r);
    let long = format!("https://service.example/{}", "a".repeat(512));
    for (url, reason) in [
        ("http://service.example/done", "must start with https://"),
        ("https://user:pw@service.example/", "user name or password"),
        ("https://service.example/done#top", "fragment"),
        ("https://service.example\\@evil.example/", "backslash"),
        ("https://xn--caf-dma.example/\u{e9}", "printable ASCII"),
        ("https:///done", "has no host"),
        ("https://2130706433/done", "not an IP address"),
        (long.as_str(), "at most 512"),
    ] {
        let e = create_with(&r, Some(url)).unwrap_err();
        assert!(e.contains(reason), "{url}: {e}");
    }
    assert_eq!(create_request_calls(&r), before, "a refused request is not created");
    let exactly_512 = format!("https://service.example/{}", "a".repeat(512 - "https://service.example/".len()));
    let id = create_with(&r, Some(&exactly_512)).unwrap();
    assert_eq!(r.info(id).return_url, Some(exactly_512));
}

/// `RequestSpec` and `RequestInfo` as a client wrote them before `return_url`.
#[derive(CandidType, Deserialize)]
struct OldSpec {
    scope: String,
    mask: u8,
    min_age: u8,
    expires_at_ns: u64,
}

#[derive(CandidType, Deserialize, Debug)]
struct OldInfo {
    request_id: u64,
    registry: Principal,
    requester: Principal,
    scope: String,
    scope_id: ByteBuf,
    mask: u8,
    min_age: u8,
    expires_at_ns: u64,
    created_at_ns: u64,
    nonce: ByteBuf,
    query_hash: ByteBuf,
    binding: ByteBuf,
    aa_challenge: ByteBuf,
    status: RequestStatus,
    attempts: u32,
    max_attempts: u32,
    environment: String,
}

#[test]
fn clients_written_before_the_field_keep_working() {
    let r = ready();
    // an old requester creates a request without the field, and reads it with the old record
    let spec = OldSpec { scope: "age-check".into(), mask: 2, min_age: 18, expires_at_ns: r.env.now_ns() + 300_000_000_000 };
    let id: ApiResult<u64> = r.env.update(r.id, r.requester, "create_request", (spec,)).unwrap();
    let id = id.unwrap();
    let old: Option<OldInfo> = r.env.query(r.id, Principal::anonymous(), "request_info", (id,));
    let old = old.expect("an old client decodes the new answer");
    assert_eq!((old.request_id, old.scope.as_str(), old.mask, old.min_age), (id, "age-check", 2, 18));
    assert_eq!(r.info(id).return_url, None);
    // a request made with a link reads the same way for an old app: the field it does not know is skipped
    let linked = create_with(&r, Some(LINK)).unwrap();
    let old: Option<OldInfo> = r.env.update(r.id, Principal::anonymous(), "request_info", (linked,)).unwrap();
    assert_eq!(old.unwrap().request_id, linked);
}

#[test]
fn an_upgrade_keeps_the_link() {
    let r = ready();
    let id = create_with(&r, Some(LINK)).unwrap();
    let before = r.info(id);
    r.env.upgrade(r.id, wasm("IPP_REGISTRY_MOCK_WASM"), candid::encode_one(()).unwrap());
    assert_eq!(r.info(id), before);
    assert_eq!(r.info(id).return_url.as_deref(), Some(LINK));
}
