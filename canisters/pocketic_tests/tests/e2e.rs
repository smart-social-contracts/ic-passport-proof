//! End to end with real proofs: the registry canister as it is deployed, the circuits' keys, and proofs of synthetic passports
//! (tools/synthetic-passport). Runs when `circuits/fixtures/` holds profile manifests, and is skipped with a
//! message before that. Layout (task `circuits`), paths relative to circuits/fixtures:
//!
//! ```text
//! <profile>.json   { "csca_proposal": "csca_proposal.json", "csca_root": "<64 hex>",
//!                    "vks": { "<circuit_id>": "vk/<circuit_id>.vk", ... },
//!                    "registration": [ { "circuit_id", "proof", "public_inputs" } x3 ] }
//! csca_proposal.json   one ipp-csca-proposal/1 adding every profile's synthetic CSCA (test mode)
//! ```
//!
//! A request proof binds a fresh raw_rand nonce, so it is made during the test, by `circuits/scripts/prove-request
//! <profile> [noaa]` (or `$IPP_REQUEST_PROVER`), which needs nargo and bb on PATH. It reads the request (JSON, hex
//! blobs, with the document tree's `leaves` for the Merkle path) on stdin and prints `{circuit_id, proof,
//! public_inputs}` in hex. Without nargo and bb the request half is skipped with a message.
use std::{io::Write, path::PathBuf, process::Command};

use candid::{encode_one, Principal};
use ipp_pocketic_tests::{registry::*, *};
use serde_bytes::ByteBuf;
use serde_json::{json, Value};

fn manifests() -> Vec<(String, Value)> {
    let dir = repo_root().join("circuits/fixtures");
    let Ok(rd) = std::fs::read_dir(&dir) else { return vec![] };
    let mut out = vec![];
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().map(|x| x == "json").unwrap_or(false) {
            let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap_or(Value::Null);
            if v.get("registration").is_some() {
                out.push((p.file_stem().unwrap().to_string_lossy().into_owned(), v));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn read(name: &Value) -> Vec<u8> {
    let p = repo_root().join("circuits/fixtures").join(name.as_str().expect("file name"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

fn on_path(tool: &str) -> bool {
    Command::new("sh").arg("-c").arg(format!("command -v {tool}")).output().map(|o| o.status.success()).unwrap_or(false)
}

struct E2e {
    env: Env,
    registry: Principal,
    requester: Principal,
}

impl E2e {
    fn prove(&self, prover: &PathBuf, profile: &str, noaa: bool, rid: u64) -> Proof {
        let info: Option<RequestInfo> = self.env.query(self.registry, Principal::anonymous(), "request_info", (rid,));
        let info = info.unwrap();
        let tree: TreeInfo = self.env.query(self.registry, Principal::anonymous(), "document_tree", ());
        let leaves: Vec<ByteBuf> = self.env.query(self.registry, Principal::anonymous(), "leaves", (0u64, 8192u32));
        let input = json!({
            "request_id": rid, "registry": hexs(self.registry.as_slice()), "requester": hexs(self.requester.as_slice()),
            "scope": info.scope, "mask": info.mask, "min_age": info.min_age, "expires_at_ns": info.expires_at_ns,
            "nonce": hexs(&info.nonce), "scope_id": hexs(&info.scope_id), "binding": hexs(&info.binding),
            "aa_challenge": hexs(&info.aa_challenge), "tree_root": hexs(&tree.root), "now_ns": self.env.now_ns(),
            "leaves": leaves.iter().map(|l| hexs(l)).collect::<Vec<_>>(),
        });
        let mut cmd = Command::new(prover);
        cmd.arg(profile);
        if noaa {
            cmd.arg("noaa");
        }
        let mut child = cmd.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn()
            .unwrap_or_else(|e| panic!("{}: {e}", prover.display()));
        child.stdin.take().unwrap().write_all(input.to_string().as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "prove-request {profile} failed");
        let p: Value = serde_json::from_slice(&out.stdout).expect("prover output is JSON");
        Proof {
            circuit_id: p["circuit_id"].as_str().unwrap().into(),
            proof: ByteBuf::from(hex(p["proof"].as_str().unwrap())),
            public_inputs: ByteBuf::from(hex(p["public_inputs"].as_str().unwrap())),
        }
    }

    fn request(&self, scope: &str, mask: u8, min_age: u8) -> u64 {
        let spec = RequestSpec { scope: scope.into(), mask, min_age, expires_at_ns: self.env.now_ns() + 900_000_000_000, return_url: None };
        let rid: ApiResult<u64> = self.env.update(self.registry, self.requester, "create_request", (spec,)).unwrap();
        rid.unwrap()
    }

    fn submit(&self, rid: u64, proof: &Proof, label: &str) -> ApiResult<Verified> {
        let (res, cycles) = self.env.update_measured::<_, ApiResult<Verified>>(
            self.registry, Principal::anonymous(), "submit_proof", (rid, proof.clone()), &[self.registry]);
        // a proof the registry will not verify is turned away at the door: a reject, which costs the registry nothing
        let res = match res {
            Ok(answer) => answer,
            Err(reject) => {
                assert_eq!(cycles[0], 0, "{label}");
                record_measurement(json!({"canister": "registry", "call": "submit_proof refused at the door",
                    "case": label, "cycles": cycles[0].to_string()}));
                return Err(reject);
            }
        };
        if res.is_ok() {
            record_measurement(json!({"canister": "registry", "call": "submit_proof (real proof)",
                "case": label, "circuit": proof.circuit_id, "proof_bytes": proof.proof.len(),
                "instructions": metric(&self.env, self.registry, "submit_proof").last_instructions,
                "cycles": cycles[0].to_string()}));
        }
        res
    }
}

fn metric(env: &Env, registry: Principal, method: &str) -> Metric {
    let ms: Vec<Metric> = env.query(registry, Principal::anonymous(), "metrics", ());
    ms.into_iter().find(|m| m.method == method).unwrap_or_else(|| panic!("no metric for {method}"))
}

/// What a call costs before it does anything: an update that its method refuses at once (a controller's `remove_vk`
/// of a key that is not there), and a replicated query. The measured calls of this test carry this overhead too.
/// And what a call costs that is turned away at the door: nothing, whatever its size. (The canister pays for the bytes
/// of every ingress message it accepts: before the door refused strangers, this 100 KB call cost 0.21B cycles.)
fn record_empty_call(env: &Env, registry: Principal) {
    let stranger = principal("e2e-stranger");
    let (res, cycles) =
        env.update_measured::<_, UnitResult>(registry, env.controller, "remove_vk", ("none".to_string(),), &[registry]);
    assert!(res.unwrap().unwrap_err().contains("unknown circuit_id"));
    record_measurement(json!({"canister": "registry", "call": "empty update (remove_vk of no key)", "cycles": cycles[0].to_string()}));
    let (_, cycles) = env.update_measured::<_, Vec<Principal>>(registry, stranger, "requesters", (), &[registry]);
    record_measurement(json!({"canister": "registry", "call": "empty replicated query (requesters)", "cycles": cycles[0].to_string()}));
    let (res, cycles) =
        env.update_measured::<_, ApiResult<u64>>(registry, stranger, "propose_update", ("x".repeat(100_000),), &[registry]);
    assert!(res.unwrap_err().contains("not authorised"));
    assert_eq!(cycles[0], 0, "a call that is turned away at the door costs nothing");
    record_measurement(json!({"canister": "registry", "call": "propose_update with 100 KB by a stranger, refused at the door",
        "cycles": cycles[0].to_string()}));
}

#[test]
fn real_proofs_end_to_end() {
    let ms = manifests();
    if ms.is_empty() {
        eprintln!("SKIPPED real_proofs_end_to_end: no profile manifests in circuits/fixtures yet");
        return;
    }
    let env = Env::new();
    let requester = principal("e2e-requester");
    let init = InitArgs { test_mode: true, requesters: vec![requester] };
    let registry = env.install(wasm("IPP_REGISTRY_WASM"), encode_one(init).unwrap());
    record_empty_call(&env, registry);
    let mut keys = std::collections::BTreeMap::new();
    for (_, m) in &ms {
        for (cid, file) in m["vks"].as_object().expect("vks") {
            keys.insert(cid.clone(), file.clone());
        }
    }
    for (cid, file) in &keys {
        let r: BlobResult =
            env.update(registry, env.controller, "set_vk", (cid.clone(), ByteBuf::from(read(file)), Flavour::Zk)).unwrap();
        r.unwrap_or_else(|e| panic!("set_vk {cid}: {e}"));
    }

    // the shared trust-anchor proposal: leaves in `add` order, the root every profile's reg_dsc proof uses
    let proposal = &ms[0].1["csca_proposal"];
    assert!(ms.iter().all(|(_, m)| &m["csca_proposal"] == proposal), "one csca_proposal for all profiles");
    let text = String::from_utf8(read(proposal)).unwrap();
    let pid: ApiResult<u64> = env.update(registry, env.controller, "propose_update", (text,)).unwrap();
    let applied: ApiResult<LogEntry> = env.update(registry, env.controller, "apply_update", (pid.unwrap(),)).unwrap();
    applied.unwrap();
    let root: ByteBuf = env.query(registry, Principal::anonymous(), "csca_root", ());
    for (profile, m) in &ms {
        assert_eq!(hexs(&root), m["csca_root"].as_str().unwrap(), "{profile}: csca_root computed by the registry");
    }

    for (profile, m) in &ms {
        // a registration is made for an open request of an allowed requester
        let spec = RequestSpec { scope: format!("{profile}/registration"), mask: 0, min_age: 0, expires_at_ns: env.now_ns() + 900_000_000_000, return_url: None };
        let rid: ApiResult<u64> = env.update(registry, requester, "create_request", (spec,)).unwrap();
        let rid = rid.unwrap();
        let proofs: Vec<Proof> = m["registration"].as_array().expect("registration").iter()
            .map(|p| Proof {
                circuit_id: p["circuit_id"].as_str().unwrap().into(),
                proof: ByteBuf::from(read(&p["proof"])),
                public_inputs: ByteBuf::from(read(&p["public_inputs"])),
            })
            .collect();
        // a tampered proof is refused by the verifier (one verification)
        let mut bad = proofs.clone();
        let mid = bad[0].proof.len() / 2;
        bad[0].proof[mid] ^= 1;
        let e: ApiResult<LeafInfo> = env.update(registry, Principal::anonymous(), "register_document", (rid, bad)).unwrap();
        assert!(e.unwrap_err().contains("rejected by the verifier"), "{profile}");

        let (res, cycles) = env.update_measured::<_, ApiResult<LeafInfo>>(
            registry, Principal::anonymous(), "register_document", (rid, proofs.clone()), &[registry]);
        res.unwrap().unwrap_or_else(|e| panic!("{profile}: register_document: {e}"));
        record_measurement(json!({"canister": "registry", "call": "register_document (real proofs)",
            "profile": profile, "instructions": metric(&env, registry, "register_document").last_instructions,
            "cycles": cycles[0].to_string()}));
        // the second registration of the same leaf is turned away at the door, which costs the registry nothing
        let (again, cycles) = env.update_measured::<_, ApiResult<LeafInfo>>(
            registry, Principal::anonymous(), "register_document", (rid, proofs), &[registry]);
        assert!(again.unwrap_err().contains("already in the document tree"), "{profile}");
        assert_eq!(cycles[0], 0, "{profile}");
        record_measurement(json!({"canister": "registry", "call": "register_document refused at the door (leaf already in the tree)",
            "profile": profile, "cycles": cycles[0].to_string()}));
    }

    let prover = std::env::var("IPP_REQUEST_PROVER").map(PathBuf::from)
        .unwrap_or_else(|_| repo_root().join("circuits/scripts/prove-request"));
    if !prover.exists() || !on_path("nargo") || !on_path("bb") {
        eprintln!("SKIPPED the request half: needs {} and nargo + bb 5.2.1 on PATH", prover.display());
        return;
    }
    let t = E2e { env, registry, requester };
    for (profile, _) in &ms {
        let aa = profile.contains("aa") && !profile.contains("noaa");
        // nationality and age 18, then replay
        let rid = t.request(&format!("{profile}/basic"), 3, 18);
        let p = t.prove(&prover, profile, aa, rid);
        let v = t.submit(rid, &p, &format!("{profile} nationality+age")).unwrap_or_else(|e| panic!("{profile}: {e}"));
        assert_eq!(v.environment, "test");
        assert_eq!(v.age_over, Some(18));
        assert!(v.nationality.is_some());
        assert_eq!(v.chip_auth, if aa { ChipAuth::aa_skipped } else { ChipAuth::none_unsupported });
        assert!(t.submit(rid, &p, "replay").is_err(), "{profile}: replay refused");
        let other = t.request(&format!("{profile}/basic"), 3, 18);
        assert!(t.submit(other, &p, "rebound").unwrap_err().contains("binding"), "{profile}: rebinding refused");
        if aa {
            // the same document with fresh Active Authentication takes the identifier over (protocol section 4)
            let fresh = t.request(&format!("{profile}/basic"), 3 | 8, 18);
            let p = t.prove(&prover, profile, false, fresh);
            let v = t.submit(fresh, &p, &format!("{profile} aa_fresh takeover")).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(v.chip_auth, ChipAuth::aa_fresh);
            let old: Option<RequestResult> = t.env.query(t.registry, t.requester, "result", (rid,));
            assert_eq!(old.unwrap().superseded_by, Some(fresh));
        }
    }
}
