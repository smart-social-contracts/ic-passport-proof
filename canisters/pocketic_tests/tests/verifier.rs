//! The registry canister's proof verifier on PocketIC: key management and its log, real UltraHonk verification of
//! zkVerify's bb v5.0.0 fixtures (log n 12 and 20), tampering, flavour enforcement, upgrade, and cost per verification.
//! `verify` is the controllers' way to check one proof against a stored key; apps reach the verifier through
//! `submit_proof` and `register_document` (tests/e2e.rs).
use candid::{encode_args, encode_one, Principal};
use ipp_pocketic_tests::{registry::*, *};
use serde_bytes::ByteBuf;
use serde_json::json;
use sha2::{Digest, Sha256};

struct V {
    env: Env,
    id: Principal,
    /// Who verifies in these tests: a controller.
    client: Principal,
}

fn setup() -> V {
    let env = Env::new();
    let arg = encode_one(InitArgs { test_mode: false, requesters: vec![] }).unwrap();
    let id = env.install(wasm("IPP_REGISTRY_WASM"), arg);
    let client = env.controller;
    V { env, id, client }
}

/// Instructions of the last verification (the `verify` row of `metrics`).
fn last_verify_instructions(v: &V) -> u64 {
    let ms: Vec<Metric> = v.env.query(v.id, Principal::anonymous(), "metrics", ());
    ms.into_iter().find(|m| m.method == "verify").expect("a verification ran").last_instructions
}

fn fx(name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    (verifier_fixture(name, "vk"), verifier_fixture(name, "proof"), verifier_fixture(name, "pubs"))
}

// A stranger's call to a controllers' method is turned away at the door (a reject of the ingress message); a
// controller's call that the method refuses answers Err. The helpers fold both into Err.

fn set_vk(v: &V, sender: Principal, cid: &str, vk: &[u8], fl: Flavour) -> BlobResult {
    v.env.update(v.id, sender, "set_vk", (cid.to_string(), ByteBuf::from(vk.to_vec()), fl)).unwrap_or_else(Err)
}

fn remove_vk(v: &V, sender: Principal, cid: &str) -> UnitResult {
    v.env.update(v.id, sender, "remove_vk", (cid.to_string(),)).unwrap_or_else(Err)
}

fn verify(v: &V, sender: Principal, cid: &str, proof: &[u8], pubs: &[u8]) -> UnitResult {
    v.env
        .update(v.id, sender, "verify", (cid.to_string(), ByteBuf::from(proof.to_vec()), ByteBuf::from(pubs.to_vec())))
        .unwrap_or_else(Err)
}

fn log(v: &V) -> Vec<LogEntry> {
    v.env.query(v.id, Principal::anonymous(), "change_log", (0u64, 1000u32))
}

#[test]
fn keys_are_controller_only_and_logged() {
    let v = setup();
    let (vk, _, _) = fx("zk_log12");
    let stranger = principal("someone-else");
    let before = log(&v);
    assert_eq!(before.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["init"]);

    // non-controllers can change nothing, and nothing is logged
    assert!(set_vk(&v, stranger, "request_noaa", &vk, Flavour::Zk).unwrap_err().contains("not authorised"));
    assert!(remove_vk(&v, stranger, "request_noaa").unwrap_err().contains("not authorised"));
    assert_eq!(log(&v), before);

    // the controller can
    let sha = set_vk(&v, v.env.controller, "request_noaa", &vk, Flavour::Zk).unwrap();
    assert_eq!(sha.as_ref(), Sha256::digest(&vk).as_slice());
    let keys: Vec<VkInfo> = v.env.query(v.id, Principal::anonymous(), "vkeys", ());
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].circuit_id, "request_noaa");
    assert_eq!(keys[0].sha256, sha.to_vec());
    assert_eq!((keys[0].log_n, keys[0].num_public_inputs, keys[0].flavour), (12, 1, Flavour::Zk));
    let stored: Option<ByteBuf> = v.env.query(v.id, Principal::anonymous(), "vk", ("request_noaa".to_string(),));
    assert_eq!(stored.unwrap().to_vec(), vk);

    remove_vk(&v, v.env.controller, "request_noaa").unwrap();
    let keys: Vec<VkInfo> = v.env.query(v.id, Principal::anonymous(), "vkeys", ());
    assert!(keys.is_empty());

    // key changes are entries of the registry's one change log: the circuit in the summary, the key's sha256 beside it
    let l = log(&v);
    assert_eq!(l.len(), 3);
    assert_eq!(l[1].kind.as_str(), "set_vk");
    assert!(l[1].summary.starts_with("request_noaa: added "), "{}", l[1].summary);
    assert_eq!((l[2].kind.as_str(), l[2].by), ("remove_vk", v.env.controller));
    assert!(l[2].summary.starts_with("request_noaa: removed "), "{}", l[2].summary);
    assert_eq!(l[1].proposal_sha256, sha);
    assert_eq!(l[2].proposal_sha256, sha);
    assert!(l.windows(2).all(|w| w[1].seq == w[0].seq + 1));
    // paging
    let page: Vec<LogEntry> = v.env.query(v.id, Principal::anonymous(), "change_log", (2u64, 1u32));
    assert_eq!(page, vec![l[2].clone()]);
}

#[test]
fn rejects_bad_keys_and_ids() {
    let v = setup();
    let (vk, _, _) = fx("zk_log12");
    let c = v.env.controller;
    assert!(set_vk(&v, c, "Request", &vk, Flavour::Zk).unwrap_err().contains("invalid circuit_id"));
    assert!(set_vk(&v, c, "", &vk, Flavour::Zk).unwrap_err().contains("invalid circuit_id"));
    assert!(set_vk(&v, c, &"a".repeat(65), &vk, Flavour::Zk).unwrap_err().contains("invalid circuit_id"));
    assert!(set_vk(&v, c, "x", &vk[..100], Flavour::Zk).unwrap_err().contains("invalid verification key"));
    assert!(remove_vk(&v, c, "nope").unwrap_err().contains("unknown circuit_id"));
}

#[test]
fn verifies_real_ultrahonk_proofs() {
    let v = setup();
    let c = v.env.controller;
    for (cid, fixture, fl) in [
        ("zk_log12", "zk_log12", Flavour::Zk),
        ("plain_log12", "plain_log12", Flavour::Plain),
        ("zk_log20", "zk_log20", Flavour::Zk),
    ] {
        let (vk, proof, pubs) = fx(fixture);
        set_vk(&v, c, cid, &vk, fl).unwrap();

        // only controllers may call verify
        let stranger = principal("someone-else");
        assert!(verify(&v, stranger, cid, &proof, &pubs).unwrap_err().contains("not authorised"));

        let (r, cycles) = v.env.update_measured::<_, UnitResult>(
            v.id,
            v.client,
            "verify",
            (cid.to_string(), ByteBuf::from(proof.clone()), ByteBuf::from(pubs.clone())),
            &[v.id],
        );
        r.unwrap().unwrap_or_else(|e| panic!("{cid}: {e}"));
        record_measurement(json!({
            "canister": "registry", "call": "verify", "circuit": cid, "flavour": format!("{fl:?}"),
            "proof_bytes": proof.len(), "instructions": last_verify_instructions(&v), "cycles": cycles[0].to_string(),
        }));

        // a flipped proof byte, a changed public input, a truncated proof: all rejected
        let mut bad = proof.clone();
        let k = bad.len() / 2;
        bad[k] ^= 1;
        assert!(verify(&v, v.client, cid, &bad, &pubs).is_err());
        let mut bad_pubs = pubs.clone();
        bad_pubs[31] ^= 1;
        assert!(verify(&v, v.client, cid, &proof, &bad_pubs).is_err());
        assert!(verify(&v, v.client, cid, &proof[..proof.len() - 32], &pubs).is_err());
        assert!(verify(&v, v.client, cid, &proof, &pubs[..pubs.len() - 1]).is_err());
        assert!(verify(&v, v.client, cid, &proof, &[pubs.clone(), pubs.clone()].concat()).is_err());
    }
    // flavour is enforced: the same key accepts both, but each circuit_id is registered for one
    let (vk, plain_proof, pubs) = fx("plain_log12");
    let (_, zk_proof, _) = fx("zk_log12");
    assert_eq!(vk, fx("zk_log12").0, "zkVerify's two log-12 fixtures share a key");
    assert!(verify(&v, v.client, "zk_log12", &plain_proof, &pubs).is_err());
    assert!(verify(&v, v.client, "plain_log12", &zk_proof, &pubs).is_err());
    // unknown circuit
    assert!(verify(&v, v.client, "nope", &zk_proof, &pubs).unwrap_err().contains("unknown circuit_id"));
    // a proof for one circuit against another key
    let (_, proof20, pubs20) = fx("zk_log20");
    assert!(verify(&v, v.client, "zk_log12", &proof20, &pubs20).is_err());
}

#[test]
fn upgrade_keeps_keys_and_log() {
    let v = setup();
    let (vk, proof, pubs) = fx("zk_log12");
    set_vk(&v, v.env.controller, "request_noaa", &vk, Flavour::Zk).unwrap();
    let keys_before: Vec<VkInfo> = v.env.query(v.id, Principal::anonymous(), "vkeys", ());
    let log_before = log(&v);

    v.env.upgrade(v.id, wasm("IPP_REGISTRY_WASM"), encode_args(()).unwrap());

    let keys_after: Vec<VkInfo> = v.env.query(v.id, Principal::anonymous(), "vkeys", ());
    assert_eq!(keys_after, keys_before);
    let stored: Option<ByteBuf> = v.env.query(v.id, Principal::anonymous(), "vk", ("request_noaa".to_string(),));
    assert_eq!(stored.unwrap().to_vec(), vk);
    let log_after = log(&v);
    assert_eq!(log_after[..log_before.len()], log_before[..]);
    assert_eq!(log_after.last().unwrap().kind, "upgrade");
    verify(&v, v.client, "request_noaa", &proof, &pubs).unwrap();
}

/// Every proof of our own circuits in circuits/fixtures, verified by the canister: what each verification costs.
/// The wrong-binding proof is valid (the registry's checks refuse it, not the verifier); the tampered one is not.
#[test]
fn our_circuits_from_circuits_fixtures() {
    let dir = repo_root().join("circuits/fixtures");
    let mut manifests = vec![];
    for profile in ["rsa_aa", "ecdsa_noaa"] {
        match std::fs::read_to_string(dir.join(format!("{profile}.json"))) {
            Ok(t) => manifests.push((profile, serde_json::from_str::<serde_json::Value>(&t).unwrap())),
            Err(_) => {
                eprintln!("SKIPPED our_circuits_from_circuits_fixtures: circuits/fixtures/{profile}.json not found");
                return;
            }
        }
    }
    let v = setup();
    let read = |name: &serde_json::Value| std::fs::read(dir.join(name.as_str().unwrap())).unwrap();
    let mut done = std::collections::BTreeSet::new();
    for (profile, m) in &manifests {
        for (cid, file) in m["vks"].as_object().unwrap() {
            if done.insert(cid.clone()) {
                set_vk(&v, v.env.controller, cid, &read(file), Flavour::Zk).unwrap();
            }
        }
        let proofs: Vec<&serde_json::Value> =
            m["registration"].as_array().unwrap().iter().chain(m["requests"].as_array().unwrap()).collect();
        for p in proofs {
            let cid = p["circuit_id"].as_str().unwrap();
            let (proof, pubs) = (read(&p["proof"]), read(&p["public_inputs"]));
            let (r, cycles) = v.env.update_measured::<_, UnitResult>(
                v.id, v.client, "verify",
                (cid.to_string(), ByteBuf::from(proof.clone()), ByteBuf::from(pubs.clone())), &[v.id]);
            r.unwrap().unwrap_or_else(|e| panic!("{profile} {cid}: {e}"));
            record_measurement(json!({"canister": "registry", "call": "verify", "circuit": cid, "profile": profile,
                "fixture": p.get("name").and_then(|n| n.as_str()).unwrap_or("registration"),
                "proof_bytes": proof.len(), "public_inputs": pubs.len() / 32,
                "instructions": last_verify_instructions(&v), "cycles": cycles[0].to_string()}));
        }
        for p in m["rejected"].as_array().unwrap() {
            let cid = p["circuit_id"].as_str().unwrap();
            let r = verify(&v, v.client, cid, &read(&p["proof"]), &read(&p["public_inputs"]));
            match p["name"].as_str().unwrap() {
                "tampered_public_input" => assert!(r.is_err(), "{profile}: tampered input accepted"),
                _ => r.unwrap_or_else(|e| panic!("{profile} {}: a valid proof was refused: {e}", p["name"])),
            }
        }
    }
}
