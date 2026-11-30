//! The file interface of the registry (canisters/registry/registry.did) as the PocketIC tests use it, and the synthetic
//! files that the manifest of the test double names (registry/tests/fixtures/files-test.manifest.json).
#![allow(non_camel_case_types)]
use candid::{CandidType, Deserialize, Principal};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};

use crate::{registry::*, Env};

pub const CHUNK: usize = 1 << 20;

/// (name, size) of the files of the test double's manifest: one chunk, two chunks, five (more than the 2 MiB a
/// response can hold), and the twin of the first (the same chunk under another name).
pub const TEST_FILES: [(&str, usize); 4] =
    [("small.json", 300), ("two-chunks.bin", CHUNK + 12345), ("large.bin", 4 * CHUNK + 512 * 1024), ("twin.json", 300)];

/// The content of a test file: blocks of sha256(name, counter), as scripts/files-manifest makes them. twin.json is
/// small.json under another name.
pub fn test_content(name: &str, size: usize) -> Vec<u8> {
    let name = if name == "twin.json" { "small.json" } else { name };
    let mut out: Vec<u8> = vec![];
    for counter in 0u64.. {
        if out.len() >= size {
            break;
        }
        out.extend(Sha256::digest([name.as_bytes(), &counter.to_le_bytes()].concat()));
    }
    out.truncate(size);
    out
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FileStatus {
    pub file_id: String,
    pub bytes: u64,
    pub sha256: ByteBuf,
    pub chunks: u32,
    pub missing: Vec<u32>,
    pub complete: bool,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: ByteBuf,
    pub certificate_version: Option<u16>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StreamingToken {
    pub file_id: String,
    pub index: u32,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StreamingCallbackHttpResponse {
    pub body: ByteBuf,
    pub token: Option<StreamingToken>,
}

candid::define_function!(pub CallbackFunc : (StreamingToken) -> (StreamingCallbackHttpResponse) query);

#[derive(CandidType, Deserialize, Clone, Debug)]
pub enum StreamingStrategy {
    Callback { callback: CallbackFunc, token: StreamingToken },
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct HttpResponse {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub body: ByteBuf,
    pub upgrade: Option<bool>,
    pub streaming_strategy: Option<StreamingStrategy>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

impl Reg {
    /// `upload_chunk` as anyone sends it. A call the door turns away is an `Err` like one the method refuses.
    pub fn upload(&self, file_id: &str, index: u32, bytes: &[u8]) -> ApiResult<FileStatus> {
        self.upload_as(Principal::anonymous(), file_id, index, bytes)
    }

    pub fn upload_as(&self, sender: Principal, file_id: &str, index: u32, bytes: &[u8]) -> ApiResult<FileStatus> {
        let args = (file_id.to_string(), index, ByteBuf::from(bytes.to_vec()));
        self.env.update(self.id, sender, "upload_chunk", args).unwrap_or_else(Err)
    }

    /// Uploads every chunk of a test file, the last first. A chunk that is stored already (the twin's) is not sent.
    pub fn upload_file(&self, name: &str, size: usize) {
        for (index, chunk) in test_content(name, size).chunks(CHUNK).enumerate().rev() {
            match self.upload(name, index as u32, chunk) {
                Ok(_) => {}
                Err(e) if e.contains("already stored") => {}
                Err(e) => panic!("{name} chunk {index}: {e}"),
            }
        }
    }

    pub fn files(&self) -> Vec<FileStatus> {
        self.env.query(self.id, Principal::anonymous(), "files", ())
    }

    /// `GET url` as the HTTP gateway sends it: a query to `http_request`.
    pub fn http_get(&self, url: &str) -> HttpResponse {
        let request = HttpRequest { method: "GET".into(), url: url.into(), headers: vec![], body: ByteBuf::new(), certificate_version: None };
        self.env.query(self.id, Principal::anonymous(), "http_request", (request,))
    }

    /// The whole body of `GET url` as the gateway assembles it: the first body, then the callback's, until there is no
    /// token. Every message is a query of this canister, so each stays below the limit of a message.
    pub fn http_get_body(&self, url: &str) -> Vec<u8> {
        let response = self.http_get(url);
        assert_eq!(response.status_code, 200, "{url}");
        let mut body = response.body.to_vec();
        let Some(StreamingStrategy::Callback { callback, token }) = response.streaming_strategy else { return body };
        assert_eq!(callback.0.principal, self.id, "the callback is a method of this canister");
        let mut next = Some(token);
        while let Some(token) = next {
            let part: StreamingCallbackHttpResponse = self.env.query(self.id, Principal::anonymous(), &callback.0.method, (token,));
            assert!(part.body.len() <= CHUNK);
            body.extend_from_slice(&part.body);
            next = part.token;
        }
        body
    }
}

/// How many cycles the canister burns a day while idle: what its memory and its compute allocation cost.
pub fn idle_cycles_burned_per_day(env: &Env, canister: Principal) -> u128 {
    let status = env.pic.canister_status(canister, Some(env.controller)).expect("canister_status");
    status.idle_cycles_burned_per_day.0.try_into().expect("a number of cycles")
}
