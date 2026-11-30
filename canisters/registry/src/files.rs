//! The files the canister holds and serves, so that the app downloads the circuits a document needs instead of
//! shipping all 48 of them, and the SRS (canisters/README.md, "Files").
//!
//! **The manifest** (files.manifest.json, made by scripts/files-manifest from the files the app pins) is compiled into
//! the wasm: for each file its id, content type, size and sha256, and the sha256 of each chunk of 1 MiB. Nothing but
//! what the manifest names can be stored, so the storage is bounded by it (98 files of 173 MiB; four chunks occur in
//! two files and are stored once, so 169 MiB).
//!
//! **Uploading is for anyone and is content-addressed.** `upload_chunk(file_id, index, bytes)` is accepted only if
//! the chunk has the length and the sha256 the manifest gives for that place, and is not stored yet. A chunk is
//! stored under its own sha256, so a stored chunk can only ever be the right one; what an upload can do is limited to
//! filling the canister with the files the operator wants in it. `check_upload` is also what the door runs
//! (door.rs), so a wrong, repeated or oversized chunk costs the canister nothing.
//!
//! **Storage.** The chunks are written one after the other in one stable memory (the layout is in state.rs); a map
//! from chunk sha256 to offset says which are there. Keyed by hash, the data survives an upgrade that changes the
//! manifest: a chunk the new manifest still names is still stored, and the ones it no longer names stay until a
//! controller has them pruned (`prune_chunks`), which also closes the gaps they leave.
//!
//! **Serving** is the HTTP gateway protocol's `http_request` (a query): `GET /files/<file id>` answers the first chunk
//! and a streaming callback that the gateway calls for the others and joins into one response, as each message of the
//! IC carries at most 2 MiB; `GET /files/<file id>?chunk=<n>` answers one chunk, for a client that wants to
//! download piece by piece and resume. The answers are not certified: the app checks the sha256 of what it gets
//! against the manifest it was built with.
use std::sync::OnceLock;

use candid::Principal;
use ic_stable_structures::Memory as _;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};

use crate::rules::{self, Ctx};
use crate::state::State;
use crate::types::*;

/// The size of a chunk, the last of a file excepted. One chunk plus its Candid encoding is well within the 2 MiB of an
/// ingress message and of a response.
pub const CHUNK_BYTES: usize = 1 << 20;
const WASM_PAGE_BYTES: u64 = 65536;
const MAX_ID_BYTES: usize = 64;
const PATH: &str = "/files/";
const CACHE_CONTROL: &str = "public, max-age=3600";

/// The test double (and the host tests) carry a small manifest of synthetic files, so that tests can upload and serve
/// whole files; the real manifest names the app's files, which are too big to ship in a test. The double never runs
/// outside test mode (lib.rs), and a test checks that the real manifest is the one the app pins.
#[cfg(any(test, feature = "mock-verifier"))]
const EMBEDDED: &str = include_str!("../tests/fixtures/files-test.manifest.json");
#[cfg(not(any(test, feature = "mock-verifier")))]
const EMBEDDED: &str = include_str!("../files.manifest.json");

type Hash = [u8; 32];

#[derive(Debug)]
pub struct File {
    pub id: String,
    pub content_type: String,
    pub bytes: u64,
    pub sha256: Hash,
    /// The sha256 of each chunk, in order.
    pub chunks: Vec<Hash>,
}

impl File {
    /// Every chunk is CHUNK_BYTES long but the last, which holds what is left.
    pub fn chunk_len(&self, index: u32) -> usize {
        let start = index as u64 * CHUNK_BYTES as u64;
        (self.bytes - start).min(CHUNK_BYTES as u64) as usize
    }
}

#[derive(Debug)]
pub struct Manifest {
    pub files: Vec<File>,
}

#[derive(Deserialize)]
struct RawManifest {
    chunk_bytes: usize,
    files: Vec<RawFile>,
}

#[derive(Deserialize)]
struct RawFile {
    id: String,
    content_type: String,
    bytes: u64,
    sha256: String,
    chunks: Vec<String>,
}

fn hash_of(hex: &str) -> Result<Hash, String> {
    let digits = hex.as_bytes();
    if digits.len() != 64 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(format!("{hex:?} is not a sha256 in hex"));
    }
    let mut hash = [0; 32];
    for (byte, pair) in hash.iter_mut().zip(digits.chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).expect("hex digits are ASCII"), 16).expect("checked above");
    }
    Ok(hash)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_BYTES && id.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Manifest, String> {
        let raw: RawManifest = serde_json::from_str(text).map_err(|e| format!("the files manifest is not JSON: {e}"))?;
        if raw.chunk_bytes != CHUNK_BYTES {
            return Err(format!("the manifest's chunks are {} bytes, the code's {CHUNK_BYTES}", raw.chunk_bytes));
        }
        let mut files: Vec<File> = vec![];
        for f in raw.files {
            if !valid_id(&f.id) || files.iter().any(|g| g.id == f.id) {
                return Err(format!("{:?} is not a file id, or is listed twice", f.id));
            }
            let chunks = f.chunks.iter().map(|c| hash_of(c)).collect::<Result<Vec<_>, _>>()?;
            if f.bytes == 0 || chunks.len() as u64 != f.bytes.div_ceil(CHUNK_BYTES as u64) {
                return Err(format!("{}: {} bytes do not make {} chunks", f.id, f.bytes, chunks.len()));
            }
            files.push(File { id: f.id, content_type: f.content_type, bytes: f.bytes, sha256: hash_of(&f.sha256)?, chunks });
        }
        Ok(Manifest { files })
    }

    pub fn file(&self, id: &str) -> Option<&File> {
        self.files.iter().find(|f| f.id == id)
    }
}

/// The manifest compiled into this build.
pub fn embedded() -> &'static Manifest {
    static MANIFEST: OnceLock<Manifest> = OnceLock::new();
    MANIFEST.get_or_init(|| Manifest::parse(EMBEDDED).expect("the embedded manifest is valid: a test parses it"))
}

fn sha256(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

// ---- storing -----------------------------------------------------------------------------------------------------

/// The file and the chunk's sha256 if `bytes` may be stored as chunk `index` of `file_id`. Only reads. The cheap
/// checks come first; the hash is the last, as it is the one that costs.
pub fn check_upload(s: &State, file_id: &str, index: u32, bytes: &[u8]) -> ApiResult<(&'static File, Hash)> {
    let file = embedded().file(file_id).ok_or_else(|| format!("{file_id:?} is not a file of this canister; `files` lists them"))?;
    let Some(want) = file.chunks.get(index as usize) else {
        return Err(format!("{file_id} has {} chunks; there is no chunk {index}", file.chunks.len()));
    };
    if bytes.len() != file.chunk_len(index) {
        return Err(format!("chunk {index} of {file_id} is {} bytes, not {}", bytes.len(), file.chunk_len(index)));
    }
    if s.file_chunks.contains_key(want) {
        return Err(format!("chunk {index} of {file_id} is already stored"));
    }
    if sha256(bytes) != *want {
        return Err(format!("the sha256 of these bytes is not the manifest's for chunk {index} of {file_id}"));
    }
    Ok((file, *want))
}

pub fn upload(s: &mut State, file_id: &str, index: u32, bytes: &[u8]) -> ApiResult<FileStatus> {
    let (file, hash) = check_upload(s, file_id, index, bytes)?;
    let at = s.config.get().file_bytes.unwrap_or(0);
    write_at(&s.file_data, at, bytes)?;
    s.file_chunks.insert(hash, at);
    s.update_config(|c| c.file_bytes = Some(at + bytes.len() as u64));
    Ok(status(s, file))
}

/// What `prune` removed and kept: (chunks, bytes) of each.
#[derive(Debug, PartialEq, Eq)]
pub struct Pruned {
    pub removed: (u64, u64),
    pub kept: (u64, u64),
}

/// Removes the stored chunks that `manifest` does not name, and moves the ones it names to the start of the memory, so
/// that the next uploads use the space again. (Stable memory itself never shrinks: what was grown stays allocated, and
/// is paid for, but is not needed again.) The chunks lie one after the other, so a chunk's length is the distance to
/// the next one.
pub fn prune(s: &mut State, manifest: &Manifest) -> Pruned {
    let mut wanted = std::collections::HashSet::new();
    manifest.files.iter().for_each(|f| wanted.extend(f.chunks.iter().copied()));
    let mut stored: Vec<(u64, Hash)> = s.file_chunks.iter().map(|e| (e.value(), *e.key())).collect();
    stored.sort();
    let used = s.config.get().file_bytes.unwrap_or(0);
    let ends: Vec<u64> = stored.iter().skip(1).map(|(at, _)| *at).chain([used]).collect();
    let (mut removed, mut kept, mut end) = ((0, 0), (0, 0), 0);
    for ((at, hash), next) in stored.into_iter().zip(ends) {
        let len = (next - at) as usize;
        if !wanted.contains(&hash) {
            s.file_chunks.remove(&hash);
            removed = (removed.0 + 1, removed.1 + len as u64);
            continue;
        }
        if at != end {
            // read it whole before writing: the two places may overlap
            let mut bytes = vec![0; len];
            s.file_data.read(at, &mut bytes);
            s.file_data.write(end, &bytes);
            s.file_chunks.insert(hash, end);
        }
        end += len as u64;
        kept = (kept.0 + 1, kept.1 + len as u64);
    }
    s.update_config(|c| c.file_bytes = Some(end));
    Pruned { removed, kept }
}

/// Controllers only: `prune` with the manifest of this build, logged in the change log. Refused if it would remove
/// nothing.
pub fn prune_chunks(s: &mut State, ctx: &Ctx, manifest: &Manifest) -> ApiResult<LogEntry> {
    if !rules::is_authorised(ctx, "prune_chunks") {
        return Err("not authorised: only controllers may call prune_chunks".into());
    }
    let pruned = prune(s, manifest);
    if pruned.removed.0 == 0 {
        return Err("every stored chunk is one the manifest names: there is nothing to prune".into());
    }
    let summary = format!(
        "{} chunks ({} bytes) of files the manifest no longer names removed; {} chunks ({} bytes) kept",
        pruned.removed.0, pruned.removed.1, pruned.kept.0, pruned.kept.1
    );
    let seq = s.append_log(ctx.now, ctx.caller, "prune_chunks", summary, &[]);
    Ok(rules::log_entry(s, seq))
}

/// Writes `bytes` at `offset` in `memory`, which grows by the pages that are missing.
fn write_at(memory: &impl ic_stable_structures::Memory, offset: u64, bytes: &[u8]) -> ApiResult<()> {
    let end = offset + bytes.len() as u64;
    let have = memory.size() * WASM_PAGE_BYTES;
    if end > have && memory.grow((end - have).div_ceil(WASM_PAGE_BYTES)) < 0 {
        return Err("the canister is out of stable memory".into());
    }
    memory.write(offset, bytes);
    Ok(())
}

fn read_chunk(s: &State, file: &File, index: u32) -> Option<Vec<u8>> {
    let at = s.file_chunks.get(file.chunks.get(index as usize)?)?;
    let mut bytes = vec![0; file.chunk_len(index)];
    s.file_data.read(at, &mut bytes);
    Some(bytes)
}

fn status(s: &State, file: &File) -> FileStatus {
    let missing: Vec<u32> = (0..file.chunks.len() as u32).filter(|i| !s.file_chunks.contains_key(&file.chunks[*i as usize])).collect();
    FileStatus {
        file_id: file.id.clone(),
        bytes: file.bytes,
        sha256: ByteBuf::from(file.sha256.to_vec()),
        chunks: file.chunks.len() as u32,
        complete: missing.is_empty(),
        missing,
    }
}

/// Every file of the manifest, with what is missing of it.
pub fn list(s: &State) -> Vec<FileStatus> {
    embedded().files.iter().map(|f| status(s, f)).collect()
}

// ---- serving -----------------------------------------------------------------------------------------------------

fn reply(status_code: u16, headers: Vec<(&str, String)>, body: Vec<u8>) -> HttpResponse {
    HttpResponse {
        status_code,
        headers: headers.into_iter().map(|(name, value)| (name.to_string(), value)).collect(),
        body: ByteBuf::from(body),
        upgrade: None,
        streaming_strategy: None,
    }
}

fn refusal(status_code: u16, why: String) -> HttpResponse {
    let headers = vec![("content-type", "text/plain; charset=utf-8".into()), ("x-content-type-options", "nosniff".into())];
    reply(status_code, headers, why.into_bytes())
}

/// `chunk=<n>` of a query string.
fn chunk_param(query: &str) -> Result<Option<u32>, String> {
    let Some(value) = query.split('&').find_map(|pair| pair.strip_prefix("chunk=")) else { return Ok(None) };
    value.parse().map(Some).map_err(|_| format!("chunk={value} is not a chunk number"))
}

/// The gateway's `http_request`: a whole file, or with `?chunk=<n>` one chunk of it.
pub fn http_request(s: &State, canister: Principal, request: &HttpRequest) -> HttpResponse {
    if request.method != "GET" {
        return refusal(405, "only GET".into());
    }
    let (path, query) = request.url.split_once('?').unwrap_or((&request.url, ""));
    let Some(file) = path.strip_prefix(PATH).and_then(|id| embedded().file(id)) else {
        return refusal(404, format!("there is no such file; the files are at {PATH}<file id>, and the `files` query lists them"));
    };
    let missing = status(s, file).missing;
    if !missing.is_empty() {
        return refusal(404, format!("{} is not complete: {} of {} chunks are not uploaded yet", file.id, missing.len(), file.chunks.len()));
    }
    let one_chunk = match chunk_param(query) {
        Ok(chunk) => chunk,
        Err(why) => return refusal(400, why),
    };
    let headers = |content_type: &str, length: usize| {
        vec![
            ("content-type", content_type.to_string()),
            ("content-length", length.to_string()),
            ("cache-control", CACHE_CONTROL.to_string()),
            ("x-content-type-options", "nosniff".to_string()),
        ]
    };
    match one_chunk {
        Some(index) => match read_chunk(s, file, index) {
            Some(bytes) => reply(200, headers("application/octet-stream", bytes.len()), bytes),
            None => refusal(404, format!("{} has {} chunks; there is no chunk {index}", file.id, file.chunks.len())),
        },
        None => {
            let first = read_chunk(s, file, 0).expect("the file is complete");
            let mut response = reply(200, headers(&file.content_type, file.bytes as usize), first);
            if file.chunks.len() > 1 {
                response.streaming_strategy = Some(StreamingStrategy::Callback {
                    callback: CallbackFunc::new(canister, "http_request_streaming_callback".into()),
                    token: StreamingToken { file_id: file.id.clone(), index: 1 },
                });
            }
            response
        }
    }
}

/// The chunk the gateway asks for, and the token for the one after it, if there is one.
pub fn streaming_callback(s: &State, token: &StreamingToken) -> ApiResult<StreamingCallbackHttpResponse> {
    let file = embedded().file(&token.file_id).ok_or("no such file")?;
    let body = read_chunk(s, file, token.index).ok_or_else(|| format!("chunk {} of {} is not stored", token.index, file.id))?;
    let next = token.index + 1;
    Ok(StreamingCallbackHttpResponse {
        body: ByteBuf::from(body),
        token: ((next as usize) < file.chunks.len()).then(|| StreamingToken { file_id: file.id.clone(), index: next }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::*;

    fn real_manifest() -> Manifest {
        Manifest::parse(include_str!("../files.manifest.json")).unwrap()
    }

    fn repo_file(path: &str) -> String {
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(path)).unwrap()
    }

    /// The embedded manifest has to be what the app pins, or the canister would serve files the app refuses.
    #[test]
    fn the_real_manifest_names_exactly_the_files_the_app_pins() {
        let manifest = real_manifest();
        let pins: serde_json::Value = serde_json::from_str(&repo_file("circuits/app-assets.manifest.json")).unwrap();
        let circuits = pins["sha256"].as_object().unwrap();
        let srs_script = repo_file("app/prover-native/srs.sh");
        let srs_pin = |var: &str| srs_script.lines().find_map(|l| l.strip_prefix(&format!("{var}="))).unwrap().to_string();
        let mut pinned: Vec<(String, String)> = circuits.iter().map(|(name, hash)| (name.clone(), hash.as_str().unwrap().into())).collect();
        pinned.push(("bn254_g1.dat".into(), srs_pin("G1_SHA256")));
        pinned.push(("bn254_g2.dat".into(), srs_pin("G2_SHA256")));
        pinned.sort();
        let named: Vec<(String, String)> = manifest.files.iter().map(|f| (f.id.clone(), to_hex(&f.sha256))).collect();
        assert_eq!(named, pinned, "run canisters/scripts/files-manifest write <circuit dir> <srs dir>");
        assert_eq!(named.len(), 98);
        let g1 = manifest.file("bn254_g1.dat").unwrap();
        assert_eq!((g1.bytes, g1.chunks.len()), (64 << 20, 64));
        assert_eq!(manifest.file("bn254_g2.dat").unwrap().bytes, 128);
        for f in &manifest.files {
            assert_eq!((0..f.chunks.len() as u32).map(|i| f.chunk_len(i) as u64).sum::<u64>(), f.bytes, "{}", f.id);
        }
        assert!(manifest.files.iter().map(|f| f.bytes).sum::<u64>() < 200 << 20, "the storage the manifest allows");
    }

    #[test]
    fn a_manifest_that_does_not_add_up_is_refused() {
        let good = include_str!("../tests/fixtures/files-test.manifest.json");
        assert!(Manifest::parse(good).is_ok());
        for (from, to, reason) in [
            ("\"chunk_bytes\": 1048576", "\"chunk_bytes\": 4096", "chunks are 4096"),
            ("\"id\": \"small.json\"", "\"id\": \"../small.json\"", "not a file id"),
            ("\"id\": \"large.bin\"", "\"id\": \"small.json\"", "listed twice"),
            ("\"bytes\": 300,", "\"bytes\": 3000000,", "do not make"),
            ("\"bytes\": 300,", "\"bytes\": 0,", "do not make"),
        ] {
            let bad = good.replacen(from, to, 1);
            assert!(Manifest::parse(&bad).err().is_some_and(|e| e.contains(reason)), "{from}");
        }
        assert!(Manifest::parse(&good.replacen("\"sha256\": \"", "\"sha256\": \"+", 1)).unwrap_err().contains("not a sha256"));
    }

    /// What the tests upload is what scripts/files-manifest wrote the fixture from.
    #[test]
    fn the_test_files_are_the_ones_the_fixture_manifest_describes() {
        for file in &embedded().files {
            let content = test_content(&file.id, file.bytes as usize);
            assert_eq!(sha256(&content), file.sha256, "{}", file.id);
            for (i, chunk) in content.chunks(CHUNK_BYTES).enumerate() {
                assert_eq!(sha256(chunk), file.chunks[i], "{} chunk {i}", file.id);
            }
        }
        assert_eq!(embedded().files.iter().map(|f| (f.id.as_str(), f.chunks.len())).collect::<Vec<_>>(), [("large.bin", 5), ("small.json", 1), ("twin.json", 1), ("two-chunks.bin", 2)]);
    }

    fn upload_all(s: &mut State, id: &str) {
        let content = test_content(id, embedded().file(id).unwrap().bytes as usize);
        for (i, chunk) in content.chunks(CHUNK_BYTES).enumerate().rev() {
            upload(s, id, i as u32, chunk).unwrap();
        }
    }

    #[test]
    fn only_the_right_chunk_for_its_place_is_taken_and_only_once() {
        let mut s = new_state(true);
        let content = test_content("two-chunks.bin", CHUNK_BYTES + 12345);
        let (first, last) = content.split_at(CHUNK_BYTES);
        for (id, index, bytes, reason) in [
            ("nope.bin", 0, first, "not a file of this canister"),
            ("two-chunks.bin", 2, first, "there is no chunk 2"),
            ("two-chunks.bin", u32::MAX, first, "there is no chunk"),
            ("two-chunks.bin", 0, last, "is 12345 bytes, not 1048576"),
            ("two-chunks.bin", 1, first, "is 1048576 bytes, not 12345"),
            ("two-chunks.bin", 0, &[], "is 0 bytes"),
            ("two-chunks.bin", 0, &vec![0; CHUNK_BYTES], "not the manifest's"),
            ("two-chunks.bin", 1, &vec![0; 12345], "not the manifest's"),
            ("large.bin", 0, first, "not the manifest's"),
        ] {
            assert!(upload(&mut s, id, index, bytes).unwrap_err().contains(reason), "{id} {index}: {reason}");
        }
        assert_eq!(s.file_chunks.len(), 0);
        assert_eq!(s.config.get().file_bytes, None);

        let status = upload(&mut s, "two-chunks.bin", 1, last).unwrap();
        assert_eq!((status.missing, status.complete), (vec![0], false));
        assert!(upload(&mut s, "two-chunks.bin", 1, last).unwrap_err().contains("already stored"));
        let status = upload(&mut s, "two-chunks.bin", 0, first).unwrap();
        assert_eq!((status.missing, status.complete, status.chunks, status.bytes), (vec![], true, 2, CHUNK_BYTES as u64 + 12345));
        assert!(upload(&mut s, "two-chunks.bin", 0, first).unwrap_err().contains("already stored"));
        assert_eq!(s.config.get().file_bytes, Some(CHUNK_BYTES as u64 + 12345), "nothing is stored twice, and nothing is wasted");
    }

    #[test]
    fn the_listing_says_which_files_are_complete() {
        let mut s = new_state(true);
        let complete = |s: &State| list(s).into_iter().map(|f| (f.file_id, f.complete)).collect::<Vec<_>>();
        let none = [("large.bin", false), ("small.json", false), ("twin.json", false), ("two-chunks.bin", false)];
        assert_eq!(complete(&s), none.map(|(id, done)| (id.to_string(), done)));
        upload_all(&mut s, "large.bin");
        let large = test_content("large.bin", 4 * CHUNK_BYTES + 512 * 1024);
        upload(&mut s, "two-chunks.bin", 0, &test_content("two-chunks.bin", CHUNK_BYTES + 12345)[..CHUNK_BYTES]).unwrap();
        let listed = list(&s);
        assert_eq!((listed[0].complete, listed[0].sha256.to_vec()), (true, sha256(&large).to_vec()));
        assert_eq!((listed[1].complete, listed[1].missing.clone()), (false, vec![0]));
        assert_eq!((listed[3].complete, listed[3].missing.clone()), (false, vec![1]));
    }

    /// Four of the real files have a chunk another file has (the compiled programs of similar circuits): such a chunk
    /// is stored once, and a file is complete when every chunk it names is stored, whichever file's upload put it there.
    #[test]
    fn a_chunk_that_two_files_share_is_stored_once() {
        let mut s = new_state(true);
        let content = test_content("small.json", 300);
        let status = upload(&mut s, "small.json", 0, &content).unwrap();
        assert!(status.complete);
        assert_eq!(s.config.get().file_bytes, Some(300));
        let twin = list(&s).into_iter().find(|f| f.file_id == "twin.json").unwrap();
        assert_eq!((twin.complete, twin.missing), (true, vec![]), "the twin has what it needs");
        assert!(upload(&mut s, "twin.json", 0, &content).unwrap_err().contains("already stored"));
        assert_eq!(s.config.get().file_bytes, Some(300), "nothing was stored a second time");
        let response = http_request(&s, canister(), &get("/files/twin.json"));
        assert_eq!((response.status_code, response.body.to_vec()), (200, content));
    }

    /// The test manifest as a later build might have it, without some of its files.
    fn manifest_without(ids: &[&str]) -> Manifest {
        let mut json: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/files-test.manifest.json")).unwrap();
        json["files"].as_array_mut().unwrap().retain(|f| !ids.contains(&f["id"].as_str().unwrap()));
        Manifest::parse(&json.to_string()).unwrap()
    }

    #[test]
    fn pruning_removes_what_the_manifest_no_longer_names_and_closes_the_gaps() {
        let mut s = new_state(true);
        for id in ["large.bin", "two-chunks.bin", "small.json"] {
            upload_all(&mut s, id);
        }
        let used = s.config.get().file_bytes.unwrap();
        let large_bytes = 4 * CHUNK_BYTES + 512 * 1024;
        let kept_bytes = CHUNK_BYTES + 12345 + 300;
        assert_eq!(used, (large_bytes + kept_bytes) as u64);

        // a build that has no large.bin: its five chunks go, and the others move down over them
        let pruned = prune(&mut s, &manifest_without(&["large.bin"]));
        assert_eq!(pruned, Pruned { removed: (5, large_bytes as u64), kept: (3, kept_bytes as u64) });
        assert_eq!(s.config.get().file_bytes, Some(kept_bytes as u64));
        for id in ["two-chunks.bin", "small.json", "twin.json"] {
            let file = embedded().file(id).unwrap();
            let content = test_content(id, file.bytes as usize);
            for (index, chunk) in content.chunks(CHUNK_BYTES).enumerate() {
                assert_eq!(read_chunk(&s, file, index as u32).unwrap(), chunk, "{id} chunk {index} after it moved");
            }
        }
        assert_eq!(status(&s, embedded().file("large.bin").unwrap()).missing.len(), 5);

        // the space is used again: the same chunks go back in, and nothing is allocated beyond what was
        upload_all(&mut s, "large.bin");
        assert_eq!(s.config.get().file_bytes, Some(used));
        // and what had moved was not written over by them
        for file in &embedded().files {
            let content = test_content(&file.id, file.bytes as usize);
            for (index, chunk) in content.chunks(CHUNK_BYTES).enumerate() {
                assert_eq!(read_chunk(&s, file, index as u32).unwrap(), chunk, "{} chunk {index} after the new uploads", file.id);
            }
        }
        // and with the manifest that names everything there is nothing left to remove
        assert_eq!(prune(&mut s, embedded()), Pruned { removed: (0, 0), kept: (8, used) });
    }

    #[test]
    fn only_a_controller_prunes_and_it_is_in_the_change_log() {
        let mut s = new_state(true);
        upload_all(&mut s, "large.bin");
        upload_all(&mut s, "small.json");
        let later = manifest_without(&["large.bin"]);
        let log_before = s.log.len();
        for who in [ctx_of(requester(), T0), ctx_of(Principal::anonymous(), T0)] {
            assert!(prune_chunks(&mut s, &who, &later).unwrap_err().contains("not authorised"));
        }
        assert!(status(&s, embedded().file("large.bin").unwrap()).complete, "a stranger removed nothing");
        assert_eq!(s.log.len(), log_before);

        let entry = prune_chunks(&mut s, &controller_ctx(), &later).unwrap();
        assert_eq!((entry.kind.as_str(), entry.seq), ("prune_chunks", log_before));
        assert!(entry.summary.starts_with("5 chunks (4718592 bytes)"), "{}", entry.summary);
        assert!(!status(&s, embedded().file("large.bin").unwrap()).complete);
        // nothing changes, nothing is logged
        assert!(prune_chunks(&mut s, &controller_ctx(), &later).unwrap_err().contains("nothing to prune"));
        assert_eq!(s.log.len(), log_before + 1);
    }

    fn get(url: &str) -> HttpRequest {
        HttpRequest { method: "GET".into(), url: url.into(), headers: vec![], body: ByteBuf::new(), certificate_version: None }
    }

    fn header<'a>(response: &'a HttpResponse, name: &str) -> Option<&'a str> {
        response.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// What the gateway does: the first body, then the callback with each token until there is none.
    fn as_the_gateway_reads(s: &State, response: HttpResponse) -> Vec<u8> {
        let mut body = response.body.to_vec();
        let Some(StreamingStrategy::Callback { callback, token }) = response.streaming_strategy else { return body };
        assert_eq!((callback.0.principal, callback.0.method.as_str()), (canister(), "http_request_streaming_callback"));
        let mut next = Some(token);
        while let Some(token) = next {
            let chunk = streaming_callback(s, &token).unwrap();
            assert!(chunk.body.len() <= CHUNK_BYTES, "every message stays below the 2 MiB limit");
            body.extend_from_slice(&chunk.body);
            next = chunk.token;
        }
        body
    }

    #[test]
    fn a_complete_file_is_served_whole_in_chunks_of_one_response_each() {
        let mut s = new_state(true);
        for id in ["small.json", "two-chunks.bin", "large.bin"] {
            upload_all(&mut s, id);
        }
        for file in &embedded().files {
            let response = http_request(&s, canister(), &get(&format!("/files/{}", file.id)));
            assert_eq!(response.status_code, 200, "{}", file.id);
            assert_eq!(header(&response, "content-type"), Some(file.content_type.as_str()));
            assert_eq!(header(&response, "content-length"), Some(file.bytes.to_string().as_str()));
            assert_eq!(header(&response, "x-content-type-options"), Some("nosniff"));
            assert_eq!(response.streaming_strategy.is_some(), file.chunks.len() > 1, "only a file of several chunks streams");
            assert!(response.body.len() <= CHUNK_BYTES && response.upgrade.is_none());
            let body = as_the_gateway_reads(&s, response);
            assert_eq!(body, test_content(&file.id, file.bytes as usize), "{} is served byte for byte", file.id);
        }
        assert!(embedded().file("large.bin").unwrap().bytes > 2 << 20, "larger than one response can be");
    }

    #[test]
    fn one_chunk_can_be_asked_for_by_itself() {
        let mut s = new_state(true);
        upload_all(&mut s, "two-chunks.bin");
        let content = test_content("two-chunks.bin", CHUNK_BYTES + 12345);
        for (url, want) in [("/files/two-chunks.bin?chunk=0", &content[..CHUNK_BYTES]), ("/files/two-chunks.bin?chunk=1", &content[CHUNK_BYTES..])] {
            let response = http_request(&s, canister(), &get(url));
            assert_eq!((response.status_code, response.body.as_slice()), (200, want), "{url}");
            assert_eq!(header(&response, "content-length"), Some(want.len().to_string().as_str()));
            assert!(response.streaming_strategy.is_none());
        }
        for (url, status) in [("/files/two-chunks.bin?chunk=2", 404), ("/files/two-chunks.bin?chunk=x", 400), ("/files/two-chunks.bin?chunk=-1", 400)] {
            assert_eq!(http_request(&s, canister(), &get(url)).status_code, status, "{url}");
        }
    }

    #[test]
    fn what_is_not_there_is_a_plain_refusal() {
        let mut s = new_state(true);
        upload(&mut s, "two-chunks.bin", 1, &test_content("two-chunks.bin", CHUNK_BYTES + 12345)[CHUNK_BYTES..]).unwrap();
        for (url, status, text) in [
            ("/files/two-chunks.bin", 404, "1 of 2 chunks are not uploaded yet"),
            ("/files/two-chunks.bin?chunk=1", 404, "1 of 2 chunks are not uploaded yet"),
            ("/files/small.json", 404, "1 of 1 chunks"),
            ("/files/nope.bin", 404, "there is no such file"),
            ("/files/", 404, "there is no such file"),
            ("/", 404, "there is no such file"),
            ("/files/../small.json", 404, "there is no such file"),
            ("/files/small.json/", 404, "there is no such file"),
        ] {
            let response = http_request(&s, canister(), &get(url));
            assert_eq!(response.status_code, status, "{url}");
            assert!(String::from_utf8_lossy(&response.body).contains(text), "{url}: {}", String::from_utf8_lossy(&response.body));
            assert_eq!(header(&response, "content-type"), Some("text/plain; charset=utf-8"));
        }
        let post = HttpRequest { method: "POST".into(), ..get("/files/small.json") };
        assert_eq!(http_request(&s, canister(), &post).status_code, 405);
        // a stream that is asked for a chunk that is not there stops with an error instead of a short file
        let token = StreamingToken { file_id: "two-chunks.bin".into(), index: 0 };
        assert!(streaming_callback(&s, &token).unwrap_err().contains("not stored"));
        assert!(streaming_callback(&s, &StreamingToken { file_id: "nope".into(), index: 0 }).is_err());
    }
}
