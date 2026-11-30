//! The files the canister holds and serves (canisters/registry/src/files.rs, canisters/README.md, "Files"): the test
//! double has a manifest of three synthetic files (one chunk, two, and five, which is more than a response holds), the
//! real wasm the manifest of the app's 98 files.
use candid::Principal;
use ipp_pocketic_tests::{files::*, registry::*, *};
use serde_bytes::ByteBuf;
use serde_json::json;
use sha2::{Digest, Sha256};

fn upload_calls(r: &Reg) -> u64 {
    let metrics: Vec<Metric> = r.env.query(r.id, Principal::anonymous(), "metrics", ());
    metrics.iter().find(|m| m.method == "upload_chunk").map_or(0, |m| m.calls)
}

/// `upload_chunk` with the cycles the canister burned for it.
fn upload_measured(r: &Reg, sender: Principal, file_id: &str, index: u32, bytes: &[u8]) -> (Result<ApiResult<FileStatus>, String>, u128) {
    let args = (file_id.to_string(), index, ByteBuf::from(bytes.to_vec()));
    let (answer, used) = r.env.update_measured(r.id, sender, "upload_chunk", args, &[r.id]);
    (answer, used[0])
}

#[test]
fn a_chunk_that_would_be_refused_is_turned_away_at_the_door_and_costs_nothing() {
    let r = Reg::new(true);
    let stranger = principal("stranger");
    let content = test_content("two-chunks.bin", CHUNK + 12345);
    let (first, last) = content.split_at(CHUNK);
    let wrong = vec![0; CHUNK];
    let oversized = vec![0; CHUNK + 4096];
    for (id, index, bytes, reason) in [
        ("two-chunks.bin", 0, wrong.as_slice(), "not the manifest's"),
        ("two-chunks.bin", 1, first, "is 1048576 bytes, not 12345"),
        ("two-chunks.bin", 0, last, "is 12345 bytes, not 1048576"),
        ("two-chunks.bin", 7, first, "there is no chunk 7"),
        ("nope.bin", 0, first, "not a file of this canister"),
        ("large.bin", 0, first, "not the manifest's"),
        ("two-chunks.bin", 0, oversized.as_slice(), "it takes at most"),
    ] {
        let (answer, used) = upload_measured(&r, stranger, id, index, bytes);
        let refusal = answer.expect_err("the ingress message is rejected: nothing ran");
        assert!(refusal.contains(reason), "{id} {index}: {refusal}");
        assert_eq!(used, 0, "{id} {index}: no cycles for a message that was not executed");
    }
    // the right short chunk with a megabyte of unread argument behind it: the ingress would be charged by its whole size
    let padded = (
        "two-chunks.bin".to_string(),
        1u32,
        ByteBuf::from(last.to_vec()),
        ByteBuf::from(vec![0; 900_000]),
    );
    let (answer, used) = r.env.update_measured::<_, ApiResult<FileStatus>>(r.id, stranger, "upload_chunk", padded, &[r.id]);
    answer.expect_err("turned away");
    assert_eq!(used[0], 0);
    assert_eq!((upload_calls(&r), r.files().iter().filter(|f| f.complete).count()), (0, 0));

    // the right chunk gets in, from anyone, and is paid for once
    let (answer, used) = upload_measured(&r, stranger, "two-chunks.bin", 0, first);
    let status = answer.unwrap().unwrap();
    assert_eq!((status.missing, status.complete), (vec![1], false));
    assert!(used > 0);
    record_measurement(json!({"canister": "registry", "call": "upload_chunk (1 MiB)",
        "instructions": r.metric("upload_chunk").last_instructions, "cycles": used.to_string(),
        "note": "the cost of the ingress message and of the hash; storage is charged by time"}));
    // the same chunk again, even from the one that sent it: turned away for nothing
    for sender in [stranger, Principal::anonymous()] {
        let (answer, used) = upload_measured(&r, sender, "two-chunks.bin", 0, first);
        assert!(answer.expect_err("a duplicate").contains("already stored"));
        assert_eq!(used, 0);
    }
    let (answer, used) = upload_measured(&r, stranger, "two-chunks.bin", 1, last);
    assert!(answer.unwrap().unwrap().complete);
    assert!(used > 0 && used < 1_000_000_000, "the short last chunk costs less than a full one");
    assert_eq!(upload_calls(&r), 2, "only the two chunks that were stored ran");
    assert!(r.upload("two-chunks.bin", 1, last).unwrap_err().contains("already stored"));
}

#[test]
fn a_complete_file_is_served_byte_for_byte_and_one_larger_than_a_response_whole() {
    let r = Reg::new(true);
    assert!(r.files().iter().all(|f| !f.complete && f.missing.len() == f.chunks as usize));
    assert_eq!(r.http_get("/files/two-chunks.bin").status_code, 404, "not before it is complete");
    for (name, size) in TEST_FILES {
        r.upload_file(name, size);
    }
    let listed = r.files();
    assert_eq!(listed.iter().map(|f| (f.file_id.as_str(), f.chunks, f.complete)).collect::<Vec<_>>(),
        [("large.bin", 5, true), ("small.json", 1, true), ("twin.json", 1, true), ("two-chunks.bin", 2, true)]);
    for (name, size) in TEST_FILES {
        let content = test_content(name, size);
        let response = r.http_get(&format!("/files/{name}"));
        assert_eq!(response.status_code, 200);
        assert_eq!(response.header("content-type"), Some(if name.ends_with(".json") { "application/json" } else { "application/octet-stream" }));
        assert_eq!(response.header("content-length"), Some(size.to_string().as_str()));
        assert!(response.body.len() <= CHUNK, "one response carries one chunk");
        assert_eq!(r.http_get_body(&format!("/files/{name}")), content, "{name} is served byte for byte");
        let listed = listed.iter().find(|f| f.file_id == name).unwrap();
        assert_eq!(listed.sha256.to_vec(), Sha256::digest(&content).to_vec());
    }
    assert!(TEST_FILES[2].1 > 2 << 20, "large.bin does not fit in one response of 2 MiB");
    // a chunk by itself
    let content = test_content("large.bin", TEST_FILES[2].1);
    assert_eq!(r.http_get("/files/large.bin?chunk=3").body.to_vec(), content[3 * CHUNK..4 * CHUNK]);
    assert_eq!(r.http_get("/files/large.bin?chunk=4").body.to_vec(), content[4 * CHUNK..]);
    assert_eq!(r.http_get("/files/large.bin?chunk=5").status_code, 404);
    // the gateway sends these as queries; as replicated calls they are not let in
    let request = HttpRequest { method: "GET".into(), url: "/files/large.bin".into(), headers: vec![], body: ByteBuf::new(), certificate_version: None };
    let (answer, used) = r.env.update_measured::<_, HttpResponse>(r.id, Principal::anonymous(), "http_request", (request,), &[r.id]);
    assert!(answer.expect_err("a replicated call").contains("read by the HTTP gateway as a query"));
    assert_eq!(used[0], 0);
    // and the listing is, as every other query
    let (replicated, used) = r.env.update_measured::<_, Vec<FileStatus>>(r.id, Principal::anonymous(), "files", (), &[r.id]);
    assert_eq!(replicated.unwrap(), listed);
    assert!(used[0] > 0);
}

#[test]
fn an_upgrade_keeps_the_files_and_the_rest_of_an_upload_goes_on_after_it() {
    let r = Reg::new(true);
    r.upload_file("two-chunks.bin", TEST_FILES[1].1);
    let large = test_content("large.bin", TEST_FILES[2].1);
    for index in [0, 2, 4] {
        r.upload("large.bin", index, large.chunks(CHUNK).nth(index as usize).unwrap()).unwrap();
    }
    let before = r.files();
    let served = r.http_get_body("/files/two-chunks.bin");
    assert_eq!(before.iter().find(|f| f.file_id == "large.bin").unwrap().missing, vec![1, 3]);

    r.env.upgrade(r.id, wasm("IPP_REGISTRY_MOCK_WASM"), candid::encode_one(()).unwrap());

    assert_eq!(r.files(), before);
    assert_eq!(r.http_get_body("/files/two-chunks.bin"), served);
    assert_eq!(r.http_get_body("/files/two-chunks.bin"), test_content("two-chunks.bin", TEST_FILES[1].1));
    assert!(r.upload("large.bin", 0, large.chunks(CHUNK).next().unwrap()).unwrap_err().contains("already stored"));
    for index in [1, 3] {
        r.upload("large.bin", index, large.chunks(CHUNK).nth(index as usize).unwrap()).unwrap();
    }
    assert_eq!(r.http_get_body("/files/large.bin"), large, "chunks stored before and after the upgrade make one file");
}

#[test]
fn only_a_controller_can_prune_and_a_canister_whose_chunks_are_all_named_has_nothing_to_prune() {
    let r = Reg::new(true);
    r.upload_file("small.json", 300);
    let (answer, used) = r.env.update_measured::<_, ApiResult<LogEntry>>(r.id, principal("stranger"), "prune_chunks", (), &[r.id]);
    assert!(answer.expect_err("turned away at the door").contains("only controllers may call prune_chunks"));
    assert_eq!(used[0], 0);
    let answer: ApiResult<LogEntry> = r.env.update(r.id, r.env.controller, "prune_chunks", ()).unwrap();
    assert!(answer.unwrap_err().contains("nothing to prune"));
    assert!(r.files().iter().any(|f| f.file_id == "small.json" && f.complete), "nothing was removed");
}

#[test]
fn the_real_canister_names_the_apps_98_files_and_turns_a_wrong_chunk_away_for_nothing() {
    let r = Reg::new(false);
    let listed = r.files();
    assert_eq!(listed.len(), 98, "48 circuits with their keys, and the two SRS files");
    assert!(listed.iter().all(|f| !f.complete && f.missing.len() == f.chunks as usize));
    let g1 = listed.iter().find(|f| f.file_id == "bn254_g1.dat").unwrap();
    assert_eq!((g1.bytes, g1.chunks), (64 << 20, 64));
    assert_eq!(r.http_get("/files/bn254_g1.dat").status_code, 404);
    let stranger = principal("stranger");
    for (index, len, reason) in [(0, CHUNK, "not the manifest's"), (63, CHUNK, "not the manifest's"), (3, 1000, "is 1000 bytes, not 1048576")] {
        let (answer, used) = upload_measured(&r, stranger, "bn254_g1.dat", index, &vec![0; len]);
        assert!(answer.expect_err("turned away").contains(reason));
        assert_eq!(used, 0);
    }
    // the synthetic files of the test double are not files of this canister
    let (answer, used) = upload_measured(&r, stranger, "small.json", 0, &test_content("small.json", 300));
    assert!(answer.expect_err("turned away").contains("not a file of this canister"));
    assert_eq!(used, 0);
}

/// With `IPP_FILES_DIR` set to a folder with the app's 98 files (the circuits that build-app-assets writes, and the
/// two SRS files of srs.sh), uploads all of them to the real canister and reads them back through the gateway's
/// protocol. Skipped without it: the files take a build of every circuit.
#[test]
fn the_apps_files_go_in_and_come_out_byte_identical() {
    let Ok(dir) = std::env::var("IPP_FILES_DIR") else {
        println!("IPP_FILES_DIR is not set: the real files are not uploaded");
        return;
    };
    let r = Reg::new(false);
    let listed = r.files();
    // what the canister's memory costs a day, with nothing in it and with the files (canister_status says)
    let (idle_before, balance_before) = (idle_cycles_burned_per_day(&r.env, r.id), r.env.pic.cycle_balance(r.id));
    let (mut stored_bytes, mut stored_chunks) = (0, 0);
    for file in &listed {
        let bytes = std::fs::read(std::path::Path::new(&dir).join(&file.file_id)).unwrap_or_else(|e| panic!("{}: {e}", file.file_id));
        assert_eq!((bytes.len() as u64, Sha256::digest(&bytes).to_vec()), (file.bytes, file.sha256.to_vec()), "{} is the manifest's", file.file_id);
        for (index, chunk) in bytes.chunks(CHUNK).enumerate() {
            // four chunks of the real files occur in two files; the second is stored already
            match r.upload(&file.file_id, index as u32, chunk) {
                Ok(_) => {
                    stored_bytes += chunk.len();
                    stored_chunks += 1;
                }
                Err(e) if e.contains("already stored") => {}
                Err(e) => panic!("{} chunk {index}: {e}", file.file_id),
            }
        }
    }
    for _ in 0..3 {
        r.env.pic.tick();
    }
    let (idle_after, balance_after) = (idle_cycles_burned_per_day(&r.env, r.id), r.env.pic.cycle_balance(r.id));
    assert!(r.files().iter().all(|f| f.complete && f.missing.is_empty()));
    let (_, used) = r.env.update_measured::<_, Vec<FileStatus>>(r.id, Principal::anonymous(), "files", (), &[r.id]);
    record_measurement(json!({"canister": "registry", "call": "files (replicated, 98 files, all complete)", "cycles": used[0].to_string()}));
    record_measurement(json!({"canister": "registry", "call": "upload_chunk, all files", "bytes": stored_bytes, "chunks": stored_chunks,
        "cycles": (balance_before - balance_after).to_string(),
        "idle_cycles_per_day_before": idle_before.to_string(), "idle_cycles_per_day_after": idle_after.to_string()}));
    for file in &listed {
        let served = r.http_get_body(&format!("/files/{}", file.file_id));
        assert_eq!((served.len() as u64, Sha256::digest(&served).to_vec()), (file.bytes, file.sha256.to_vec()), "{} is served as it was uploaded", file.file_id);
    }
}
