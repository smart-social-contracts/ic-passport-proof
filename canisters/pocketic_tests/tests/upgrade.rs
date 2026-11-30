//! An upgrade keeps every kind of state: each of the 19 memories of canisters/registry/src/state.rs is filled, read
//! back after the upgrade, and then used, so that what was only readable by the rules (the nullifiers, the leaf
//! index, the rate window, the registration bucket, the order of deletion) is shown to be there too.
use std::time::Duration;

use candid::{encode_one, Principal};
use ipp_pocketic_tests::{files::*, protocol::*, registry::*, *};
use serde_bytes::ByteBuf;

/// Everything a query can read.
#[derive(Debug, PartialEq)]
struct Readable {
    status: Status,
    requesters: Vec<Principal>,
    tree: TreeInfo,
    leaves: Vec<ByteBuf>,
    csca_root: Vec<u8>,
    csca_entries: Vec<CscaEntry>,
    csca_leaves: Vec<ByteBuf>,
    trust_anchors: Vec<TrustAnchor>,
    keys: Vec<VkInfo>,
    key: Option<ByteBuf>,
    requests: Vec<Option<RequestInfo>>,
    results: Vec<Option<RequestResult>>,
    log: Vec<LogEntry>,
    metrics: Vec<Metric>,
    files: Vec<FileStatus>,
    file: Vec<u8>,
}

fn readable(r: &Reg, requests: &[u64]) -> Readable {
    let anyone = Principal::anonymous();
    Readable {
        status: r.env.query(r.id, anyone, "status", ()),
        requesters: r.requesters(),
        tree: r.tree(),
        leaves: r.env.query(r.id, anyone, "leaves", (0u64, 100u32)),
        csca_root: r.csca_root(),
        csca_entries: r.env.query(r.id, anyone, "csca_entries", (0u64, 100u32)),
        csca_leaves: r.env.query(r.id, anyone, "csca_leaves", ()),
        trust_anchors: r.env.query(r.id, anyone, "trust_anchors", (0u32, 100u32)),
        keys: r.env.query(r.id, anyone, "vkeys", ()),
        key: r.env.query(r.id, anyone, "vk", ("request_noaa".to_string(),)),
        requests: requests.iter().map(|id| r.env.query(r.id, anyone, "request_info", (*id,))).collect(),
        results: requests.iter().map(|id| r.result(r.requester, *id)).collect(),
        log: r.log(),
        metrics: r.env.query(r.id, anyone, "metrics", ()),
        files: r.files(),
        file: r.http_get_body("/files/two-chunks.bin"),
    }
}

#[test]
fn an_upgrade_keeps_every_kind_of_state() {
    let r = Reg::new(true);
    let other = principal("second-requester");
    r.add_requester(r.env.controller, other).unwrap();

    // a verification key; one applied trust-anchor proposal and one that is still pending
    let key = verifier_fixture("zk_log12", "vk");
    let set: BlobResult =
        r.env.update(r.id, r.env.controller, "set_vk", ("request_noaa".to_string(), ByteBuf::from(key.clone()), Flavour::Zk)).unwrap();
    set.unwrap();
    r.add_anchor("synthetic-anchor-1.json");
    let pending = r.propose(r.env.controller, &fixture("synthetic-anchor-2.json")).unwrap();

    // files: one complete, one of which only a chunk is stored
    r.upload_file("two-chunks.bin", TEST_FILES[1].1);
    r.upload("large.bin", 2, &test_content("large.bin", TEST_FILES[2].1)[2 * CHUNK..3 * CHUNK]).unwrap();

    // documents; requests that are open, answered, failed, and about to expire
    r.register(r.registration(word_from_seed("doc-0"))).unwrap();
    r.register(r.registration(word_from_seed("doc-1"))).unwrap();
    let open = r.create("vote", 2, 21, 3600).unwrap();
    let answered = r.create("vote", 0, 0, 3600).unwrap();
    r.submit(answered, request_proof(&r.inputs(answered, nul("holder"), 0, None))).unwrap();
    let failed = r.create("vote", 0, 0, 3600).unwrap();
    let mut garbage = request_proof(&r.inputs(failed, nul("garbage"), 0, None));
    garbage.proof = ByteBuf::from(vec![7u8; 64]);
    for _ in 0..5 {
        r.submit(failed, garbage.clone()).unwrap_err();
    }
    let expiring = r.create("vote", 0, 0, 60).unwrap();

    // the registration bucket emptied by rejected registrations, and the second requester at its rate limit
    for i in 0..30 {
        let mut bad = r.registration(word_from_seed(&format!("garbage {i}")));
        bad[0].proof = ByteBuf::from(vec![1u8; 32]);
        r.register(bad).unwrap_err();
    }
    assert!(r.register(r.registration(word_from_seed("doc-2"))).unwrap_err().contains("rate-limited"));
    for i in 0..120 {
        r.create_as(other, &format!("burst-{i}"), 0, 0, 3600).unwrap();
    }
    assert!(r.create_as(other, "one too many", 0, 0, 3600).unwrap_err().contains("rate limit"));

    let requests = [open, answered, failed, expiring];
    let before = readable(&r, &requests);
    let proposal_before: Option<ProposalInfo> = r.env.query(r.id, Principal::anonymous(), "proposal", (pending,));
    assert_eq!(before.status.documents, 2);
    assert_eq!(before.file, test_content("two-chunks.bin", TEST_FILES[1].1));
    assert_eq!(before.files.iter().map(|f| f.complete).collect::<Vec<_>>(), [false, false, false, true]);
    assert_eq!((before.keys.len(), before.trust_anchors.len(), before.csca_entries.len()), (1, 1, 1));
    assert_eq!(before.requests.iter().map(|i| i.as_ref().unwrap().status.clone()).collect::<Vec<_>>(),
        [RequestStatus::Open, RequestStatus::Verified, RequestStatus::Failed, RequestStatus::Open]);
    assert!(before.metrics.iter().any(|m| m.method == "verify" && m.calls > 30));

    r.env.upgrade(r.id, wasm("IPP_REGISTRY_MOCK_WASM"), encode_one(()).unwrap());

    // everything a query can read is as it was; the log has one more entry
    let mut after = readable(&r, &requests);
    assert_eq!(after.log.pop().unwrap().kind, "upgrade");
    assert_eq!(after, before);
    assert_eq!(after.key.unwrap().to_vec(), key);
    let proposal_after: Option<ProposalInfo> = r.env.query(r.id, Principal::anonymous(), "proposal", (pending,));
    assert_eq!((proposal_after.as_ref().unwrap().status.as_str(), &proposal_after), ("pending", &proposal_before));

    // what only the rules read is there too:
    // the rate window of the second requester, and the bucket of rejected registrations
    assert!(r.create_as(other, "still too many", 0, 0, 3600).unwrap_err().contains("rate limit"));
    assert!(r.register(r.registration(word_from_seed("doc-2"))).unwrap_err().contains("rate-limited"));
    // the nullifier of the answered request, in its scope
    let again = r.create("vote", 0, 0, 3600).unwrap();
    assert!(r.submit(again, request_proof(&r.inputs(again, nul("holder"), 0, None))).unwrap_err().contains("nullifier used"));
    // the request states and their counters
    assert!(r.submit(failed, request_proof(&r.inputs(failed, nul("late"), 0, None))).unwrap_err().contains("5 proofs were rejected"));
    assert!(r.submit(answered, request_proof(&r.inputs(answered, nul("late"), 0, None))).unwrap_err().contains("already been answered"));
    r.submit(open, request_proof(&r.inputs(open, nul("second holder"), 0, None))).unwrap();
    // the pending proposal, which is applied now and gives the root crypto-py computed for both anchors
    r.apply(r.env.controller, pending).unwrap();
    assert_eq!(hexs(&r.csca_root()), vectors()["csca_roots_after"]["anchor-2"].as_str().unwrap());
    // a minute later the bucket and the rate window have room again; the leaf index still knows the documents
    r.env.advance(Duration::from_secs(61));
    assert!(r.register(r.registration(word_from_seed("doc-1"))).unwrap_err().contains("already in the document tree"));
    assert_eq!(r.register(r.registration(word_from_seed("doc-2"))).unwrap().index, 2);
    assert_eq!(r.info(expiring).status, RequestStatus::Expired);
    r.create_as(other, "next minute", 0, 0, 3600).unwrap();
    // the order of deletion: 30 days after it expired, the short request goes with the next requests that are created
    r.env.advance(Duration::from_secs(30 * 24 * 3600));
    r.create("later", 0, 0, 3600).unwrap();
    let gone: Option<RequestInfo> = r.env.query(r.id, Principal::anonymous(), "request_info", (expiring,));
    assert!(gone.is_none(), "deleted 30 days after its expiry");
    // the key is still the one a controller can replace or remove, and the log goes on from where it was
    let removed: UnitResult = r.env.update(r.id, r.env.controller, "remove_vk", ("request_noaa".to_string(),)).unwrap();
    removed.unwrap();
    let log = r.log();
    assert!(log.windows(2).all(|w| w[1].seq == w[0].seq + 1));
    assert_eq!(log[..before.log.len()], before.log[..]);
    assert_eq!(log.last().unwrap().kind, "remove_vk");
}
