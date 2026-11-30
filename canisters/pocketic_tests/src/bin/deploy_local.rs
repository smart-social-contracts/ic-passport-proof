//! A local IC for the app: PocketIC in live mode with its HTTP gateway and the registry canister in TEST MODE.
//! Run by canisters/scripts/deploy-local.sh, which prepares the arguments. Keeps running until Ctrl-C or stdin
//! closes; the instance goes away with it.
//!
//!   deploy_local <registry.wasm> <vk dir> <csca proposal> <controller SPKI DER> <out.json> <requesters>
//!
//! <csca proposal> is one proposal file, or a directory of tools/csca-update's parts (proposal-*.json), applied in
//! name order. <requesters> are the principals (text, separated by commas or spaces) allowed to create requests; the empty
//! string means nobody can, as on any registry installed without a list.
//!
//! With `IPP_FILES_DIR` set to a folder with the files the canister serves to the app (canisters/README.md, "Files":
//! the circuits that circuits/scripts/build-app-assets writes and the two SRS files, each named by its id), they are
//! uploaded too, so that an app that downloads its circuits finds them on this local IC.
//!
//! The controller is a throwaway Ed25519 identity made by the script in the build folder (its principal is
//! derived from the public key); PocketIC's management API does not check signatures, the PEM is there so that
//! an agent (dfx, icp, the app's client) can make controller calls through the gateway later.
use std::{
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
};

use candid::{decode_one, encode_args, encode_one, CandidType, Deserialize, Principal};
use ipp_pocketic_tests::{
    files::{FileStatus, CHUNK},
    registry::InitArgs,
    Flavour,
};
use pocket_ic::PocketIcBuilder;
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha224};

fn call<A: candid::utils::ArgumentEncoder, R: CandidType + for<'de> Deserialize<'de>>(
    pic: &pocket_ic::PocketIc,
    id: Principal,
    sender: Principal,
    method: &str,
    args: A,
) -> R {
    let bytes = pic
        .update_call(id, sender, method, encode_args(args).unwrap())
        .unwrap_or_else(|e| panic!("{method}: {}", e.reject_message));
    decode_one(&bytes).unwrap_or_else(|e| panic!("{method}: {e}"))
}

fn file_statuses(pic: &pocket_ic::PocketIc, registry: Principal) -> Vec<FileStatus> {
    decode_one(&pic.query_call(registry, Principal::anonymous(), "files", encode_args(()).unwrap()).unwrap()).unwrap()
}

/// Uploads from `dir` every chunk the canister still lacks, as the anonymous principal: `upload_chunk` is open to
/// anyone. The canister takes only the chunks of its manifest, so a file in `dir` that is not the manifest's stops
/// the deployment with the canister's reason. Returns how many files it holds completely afterwards.
fn upload_files(pic: &pocket_ic::PocketIc, registry: Principal, dir: &Path) -> usize {
    for id in file_statuses(pic, registry).into_iter().map(|f| f.file_id) {
        // Read again for each file: a chunk that two files share was stored with the first of them.
        let missing = file_statuses(pic, registry).into_iter().find(|f| f.file_id == id).map(|f| f.missing).unwrap_or_default();
        if missing.is_empty() {
            continue;
        }
        let path = dir.join(&id);
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        for index in missing {
            let chunk = bytes.chunks(CHUNK).nth(index as usize).unwrap_or_else(|| panic!("{} has no chunk {index}", path.display()));
            let taken: Result<FileStatus, String> =
                call(pic, registry, Principal::anonymous(), "upload_chunk", (id.clone(), index, ByteBuf::from(chunk.to_vec())));
            taken.unwrap_or_else(|e| panic!("upload_chunk {id} {index}: {e}"));
        }
    }
    file_statuses(pic, registry).iter().filter(|f| f.complete).count()
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [registry_wasm, vk_dir, proposal, controller_der, out, requesters] = &a[..] else {
        eprintln!("usage: deploy_local <registry.wasm> <vk dir> <csca proposal> <controller DER> <out.json> <requesters>");
        std::process::exit(2);
    };
    let requesters: Vec<Principal> = requesters
        .split([',', ' '])
        .filter(|t| !t.is_empty())
        .map(|t| Principal::from_text(t).unwrap_or_else(|e| panic!("requester {t}: {e}")))
        .collect();
    let der = std::fs::read(controller_der).expect("controller public key (DER)");
    let mut p = Sha224::digest(&der).to_vec();
    p.push(0x02); // self-authenticating principal
    let controller = Principal::from_slice(&p);

    // Start the server first, with a 30-day TTL, and let the builder reuse it. The default TTL is 60 s since the last
    // operation, and the keepalive below cannot run while the laptop sleeps: after a 28-minute suspend the local IC
    // was gone.
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(pocket_ic::start_server(
        pocket_ic::StartServerParams { reuse: true, ttl: Some(std::time::Duration::from_secs(30 * 24 * 3600)), ..Default::default() },
    ));
    let mut pic = PocketIcBuilder::new().with_nns_subnet().with_application_subnet().build();
    let ip: Option<IpAddr> = std::env::var("IPP_LOCAL_BIND").ok().map(|s| s.parse().expect("IPP_LOCAL_BIND"));
    let port: Option<u16> = std::env::var("IPP_LOCAL_PORT").ok().map(|s| s.parse().expect("IPP_LOCAL_PORT"));
    let gateway = pic.make_live_with_params(ip, port, None, None);

    let app_subnet = pic.topology().get_app_subnets()[0];
    let registry = pic.create_canister_on_subnet(Some(controller), None, app_subnet);
    pic.add_cycles(registry, 100_000_000_000_000);
    let init = encode_one(InitArgs { test_mode: true, requesters: requesters.clone() }).unwrap();
    pic.install_canister(registry, std::fs::read(registry_wasm).expect(registry_wasm), init, Some(controller));
    let mut keys = vec![];
    let mut entries: Vec<PathBuf> = std::fs::read_dir(vk_dir).expect(vk_dir).flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries.into_iter().filter(|p| p.extension().map(|x| x == "vk").unwrap_or(false)) {
        let cid = path.file_stem().unwrap().to_string_lossy().into_owned();
        let r: Result<ByteBuf, String> =
            call(&pic, registry, controller, "set_vk", (cid.clone(), ByteBuf::from(std::fs::read(&path).unwrap()), Flavour::Zk));
        r.unwrap_or_else(|e| panic!("set_vk {cid}: {e}"));
        keys.push(cid);
    }
    // One proposal file, or a directory of csca-update's parts (proposal-001.json, ...), applied in name order.
    let files: Vec<PathBuf> = if std::path::Path::new(proposal).is_dir() {
        let mut v: Vec<PathBuf> = std::fs::read_dir(proposal)
            .expect(proposal)
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let n = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                n.starts_with("proposal-") && n.ends_with(".json")
            })
            .collect();
        v.sort();
        assert!(!v.is_empty(), "{proposal}: no proposal-*.json in it");
        v
    } else {
        vec![PathBuf::from(proposal)]
    };
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        let pid: Result<u64, String> = call(&pic, registry, controller, "propose_update", (text,));
        let pid = pid.unwrap_or_else(|e| panic!("propose_update {}: {e}", file.display()));
        let applied: Result<ipp_pocketic_tests::registry::LogEntry, String> =
            call(&pic, registry, controller, "apply_update", (pid,));
        applied.unwrap_or_else(|e| panic!("apply_update {}: {e}", file.display()));
    }
    let csca_root: ByteBuf = decode_one(&pic.query_call(registry, Principal::anonymous(), "csca_root", encode_args(()).unwrap()).unwrap()).unwrap();
    let files_dir = std::env::var("IPP_FILES_DIR").ok().filter(|dir| !dir.is_empty());
    let files_complete = files_dir.as_ref().map_or(0, |dir| upload_files(&pic, registry, Path::new(dir)));

    let info = serde_json::json!({
        "gateway": gateway.as_str(),
        "registry": registry.to_text(),
        // the registry verifies the proofs itself; the key is kept for tools written for two canisters
        "verifier": registry.to_text(),
        "controller": controller.to_text(),
        "root_key": pic.root_key().map(|k| ipp_pocketic_tests::registry::hexs(&k)),
        "test_mode": true,
        "requesters": requesters.iter().map(|p| p.to_text()).collect::<Vec<_>>(),
        "verification_keys": keys,
        "csca_root": ipp_pocketic_tests::registry::hexs(&csca_root),
        "csca_proposals": files.iter().map(|f| f.display().to_string()).collect::<Vec<_>>(),
        // how many of the files for the app the registry holds completely (the app asks for them with queries to http_request)
        "files_complete": files_complete,
        "link_example": format!("ipp://request?c={}&r=<request id>", registry.to_text()),
    });
    std::fs::write(out, serde_json::to_string_pretty(&info).unwrap() + "\n").unwrap();
    println!("{}", serde_json::to_string_pretty(&info).unwrap());
    println!("TEST MODE: results carry environment \"test\". Trust anchors: {proposal}.");
    if files_dir.is_none() {
        println!("No files for the app: it cannot download its circuits from this registry. Pass IPP_FILES_DIR=<folder with the files>.");
    }
    if requesters.is_empty() {
        println!("No requester is allowed: nobody can create requests yet. Pass IPP_REQUESTERS=<principal>,... or call add_requester as the controller.");
    }
    println!("Running. Ctrl-C (or close stdin) to stop; the local IC goes away with this process.");
    // The PocketIC server shuts down 60 s after its last operation (its --ttl; an idle local IC was gone after 150 s),
    // so ask it the time every 20 s while waiting for stdin to close (or forever with IPP_LOCAL_FOREVER).
    let forever = std::env::var("IPP_LOCAL_FOREVER").is_ok();
    let (closed_tx, closed) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let mut sink = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut sink);
        let _ = closed_tx.send(());
    });
    let keepalive = std::time::Duration::from_secs(20);
    let mut stdin_open = true;
    loop {
        if stdin_open {
            if closed.recv_timeout(keepalive) != Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                if !forever {
                    break;
                }
                stdin_open = false;
            }
        } else {
            std::thread::sleep(keepalive);
        }
        let _ = pic.get_time();
    }
    pic.stop_live();
}
