//! What `inspect_message` decides: which ingress calls are let in.
//!
//! The IC charges a canister for every ingress message it accepts, by the byte, whatever the method then answers: a
//! stranger's 100 KB to `propose_update` cost 0.21B cycles although the method refused it. A call that is dropped
//! here costs nothing. So every call that its method would refuse without spending anything is refused here first,
//! and nothing unknown or oversized gets in:
//!
//! - the controllers' methods only from a controller (the same `is_authorised` the methods use);
//! - `create_request` only from a listed requester;
//! - `submit_proof` and `register_document` only if they pass every check that needs no verification, and are no
//!   larger than the largest proofs the method takes;
//! - `upload_chunk` only for a chunk the manifest names, of its length and sha256, that is not stored yet, and in an
//!   argument no larger than that chunk and a small envelope: anyone may upload, and a chunk is paid for (about 2.2B
//!   cycles for 1 MiB of ingress) only if it is one the canister wants (copies that were accepted before the first one
//!   ran, and wait in the ingress pool, are still charged: canisters/README.md, "Cost");
//! - the queries, which anyone may also send as replicated calls for a certified answer (the app does, for
//!   `request_info`), with arguments of at most 1 KiB;
//! - not the methods that read the files (`http_request`, its streaming callback, `files`): they answer up to 1 MiB, which
//!   a replicated call would make the canister pay for, and they are read as queries;
//! - no other method name.
//!
//! This is an optimisation, not the check: the IC does not run it for calls from other canisters, and the methods
//! check everything again.
use candid::utils::{decode_args_with_config, ArgumentDecoder};
use candid::DecoderConfig;
use serde_bytes::ByteBuf;

use crate::files;
use crate::rules::{self, Ctx};
use crate::state::State;
use crate::types::{ApiResult, Proof};

/// Updates that only controllers may call.
const CONTROLLER_METHODS: [&str; 8] =
    ["propose_update", "apply_update", "add_requester", "remove_requester", "set_vk", "remove_vk", "verify", "prune_chunks"];

/// Queries. The largest argument any of them takes is a circuit id.
const QUERIES: [&str; 16] = [
    "request_info",
    "result",
    "document_tree",
    "leaves",
    "csca_root",
    "csca_leaves",
    "csca_entries",
    "trust_anchors",
    "proposal",
    "requesters",
    "vkeys",
    "vk",
    "change_log",
    "status",
    "metrics",
    "__get_candid_interface_tmp_hack",
];

/// The queries that read the files (files.rs): the HTTP gateway's two, which answer up to 1 MiB (69M cycles as a
/// replicated call), and the listing (12M). They are read as queries; a replicated call would only cost the canister
/// cycles, and the app does not need a certified answer to what it checks against its own hashes.
const FILE_READS: [&str; 3] = ["http_request", "http_request_streaming_callback", "files"];

/// The most a query or `create_request` (whose scope is at most 256 bytes) is given.
const SMALL_ARGUMENT_BYTES: usize = 1024;
/// The most one `Proof` can take in an argument: the largest proof, and room for its circuit id, its public inputs
/// and the encoding.
const PROOF_ARGUMENT_BYTES: usize = rules::MAX_PROOF_BYTES + 1024;
/// What an `upload_chunk` argument has besides the chunk: the Candid header, the file id (at most 64 bytes), the index
/// and the length of the chunk.
const UPLOAD_ENVELOPE_BYTES: usize = 256;
/// The most `upload_chunk` can take before it is read: a whole chunk and the envelope.
const CHUNK_ARGUMENT_BYTES: usize = files::CHUNK_BYTES + UPLOAD_ENVELOPE_BYTES;

fn at_most(limit: usize, method: &str, arg: &[u8]) -> ApiResult<()> {
    if arg.len() <= limit {
        return Ok(());
    }
    Err(format!("the arguments of {method} are {} bytes; it takes at most {limit}", arg.len()))
}

/// The arguments as the method itself will decode them (ic-cdk's decoder and its limit on skipped data). So what
/// passes here decodes there, and what does not would only make the method trap.
fn decode<'a, T: ArgumentDecoder<'a>>(method: &str, arg: &'a [u8]) -> ApiResult<T> {
    let mut config = DecoderConfig::new();
    config.set_skipping_quota(10_000);
    decode_args_with_config(arg, &config).map_err(|e| format!("the arguments of {method} do not decode: {e}"))
}

/// Ok to let the call in, or the reason it is refused.
pub fn inspect(s: &State, ctx: &Ctx, method: &str, arg: &[u8]) -> ApiResult<()> {
    match method {
        _ if CONTROLLER_METHODS.contains(&method) => {
            if rules::is_authorised(ctx, method) {
                Ok(())
            } else {
                Err(format!("not authorised: only controllers may call {method}"))
            }
        }
        "create_request" => {
            at_most(SMALL_ARGUMENT_BYTES, method, arg)?;
            rules::check_requester(s, &ctx.caller)
        }
        "submit_proof" => {
            at_most(PROOF_ARGUMENT_BYTES, method, arg)?;
            let (id, proof): (u64, Proof) = decode(method, arg)?;
            rules::check_submit(s, ctx, id, &proof).map(|_| ())
        }
        "register_document" => {
            at_most(3 * PROOF_ARGUMENT_BYTES, method, arg)?;
            let (id, proofs): (u64, Vec<Proof>) = decode(method, arg)?;
            rules::check_register(s, ctx, id, &proofs).map(|_| ())
        }
        "upload_chunk" => {
            at_most(CHUNK_ARGUMENT_BYTES, method, arg)?;
            let (file_id, index, bytes): (String, u32, ByteBuf) = decode(method, arg)?;
            let (file, _) = files::check_upload(s, &file_id, index, &bytes)?;
            // Nothing rides along with the chunk: a short last chunk with a megabyte of unread arguments after it would
            // be charged as ingress by its whole size.
            at_most(file.chunk_len(index) + UPLOAD_ENVELOPE_BYTES, method, arg)
        }
        _ if FILE_READS.contains(&method) => {
            Err(format!("{method} is read as a query (the HTTP gateway does); as a replicated call it is not let in"))
        }
        _ if QUERIES.contains(&method) => at_most(SMALL_ARGUMENT_BYTES, method, arg),
        _ => Err(format!("this canister has no method {method}")),
    }
}

#[cfg(test)]
mod tests {
    use candid::{encode_args, Principal};
    use serde_bytes::ByteBuf;

    use super::*;
    use crate::test_support::*;
    use crate::types::{HttpRequest, RequestSpec, StreamingToken};

    fn stranger() -> Ctx {
        ctx_of(principal("stranger"), T0)
    }

    /// (name, is a query) of every method in registry.did.
    fn interface() -> Vec<(String, bool)> {
        let did = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/registry.did")).unwrap();
        let methods: Vec<(String, bool)> = did
            .lines()
            .filter_map(|line| line.trim().strip_prefix('"'))
            .map(|rest| (rest.split('"').next().unwrap().to_string(), rest.ends_with("query;")))
            .collect();
        assert!(methods.len() >= 26, "{methods:?}");
        methods
    }

    #[test]
    fn every_method_of_the_interface_has_a_rule_and_nothing_else_gets_in() {
        let s = new_state(true);
        let empty = encode_args(()).unwrap();
        for (method, is_query) in interface() {
            let verdict = inspect(&s, &stranger(), &method, &empty);
            if FILE_READS.contains(&method.as_str()) {
                assert!(verdict.unwrap_err().contains("is read as a query"), "{method}");
            } else if is_query {
                assert_eq!(verdict, Ok(()), "{method}: anyone may send a query as a replicated call");
            } else {
                let reason = verdict.expect_err(&method);
                assert!(!reason.contains("has no method"), "{method} has no rule: {reason}");
            }
        }
        for unknown in ["", "nope", "canister_inspect_message", "Request_info"] {
            assert!(inspect(&s, &controller_ctx(), unknown, &empty).unwrap_err().contains("has no method"));
        }
    }

    #[test]
    fn the_controllers_methods_are_for_controllers() {
        let s = new_state(true);
        let big = encode_args(("x".repeat(1_000_000),)).unwrap();
        for method in CONTROLLER_METHODS {
            assert_eq!(inspect(&s, &controller_ctx(), method, &big), Ok(()), "{method}");
            for who in [stranger(), ctx_of(requester(), T0), ctx_of(Principal::anonymous(), T0)] {
                let reason = inspect(&s, &who, method, &big).unwrap_err();
                assert_eq!(reason, format!("not authorised: only controllers may call {method}"));
            }
        }
    }

    #[test]
    fn queries_and_create_request_take_small_arguments_only() {
        let s = new_state(true);
        let at_the_limit = vec![0; SMALL_ARGUMENT_BYTES];
        let over = vec![0; SMALL_ARGUMENT_BYTES + 1];
        for (method, is_query) in interface() {
            if is_query && !FILE_READS.contains(&method.as_str()) {
                // not even a controller's oversized query gets in: nothing needs it
                assert_eq!(inspect(&s, &stranger(), &method, &at_the_limit), Ok(()), "{method}");
                assert!(inspect(&s, &controller_ctx(), &method, &over).unwrap_err().contains("at most 1024"), "{method}");
            }
        }
        let return_url = Some(format!("https://example.com/{}", "a".repeat(crate::return_url::MAX_BYTES - 20)));
        let spec = RequestSpec { scope: "s".repeat(256), mask: 0, min_age: 0, expires_at_ns: T0 + 1, return_url };
        let arg = encode_args((spec,)).unwrap();
        assert!(arg.len() < SMALL_ARGUMENT_BYTES - 100, "the longest scope and the longest return link fit with room to spare");
        assert_eq!(inspect(&s, &ctx_of(requester(), T0), "create_request", &arg), Ok(()));
        assert!(inspect(&s, &stranger(), "create_request", &arg).unwrap_err().contains("not an allowed requester"));
        assert!(inspect(&s, &ctx_of(requester(), T0), "create_request", &over).unwrap_err().contains("at most 1024"));
    }

    #[test]
    fn proofs_get_in_only_if_their_method_would_verify_them() {
        let s = new_state(true);
        let anyone = ctx_of(Principal::anonymous(), T0);
        let proof = Proof { circuit_id: "request_noaa".into(), proof: ByteBuf::from(vec![1]), public_inputs: ByteBuf::from(vec![0; 320]) };
        // decoded and checked: there is no such request (what passes the checks is in rules_tests.rs and the PocketIC tests)
        let arg = encode_args((7u64, proof.clone())).unwrap();
        assert_eq!(inspect(&s, &anyone, "submit_proof", &arg), Err("unknown request".into()));
        let arg = encode_args((7u64, vec![proof.clone(), proof.clone(), proof.clone()])).unwrap();
        assert_eq!(inspect(&s, &anyone, "register_document", &arg), Err("unknown request".into()));
        // what the method could not decode does not get in, whoever sends it
        for method in ["submit_proof", "register_document"] {
            for garbage in [vec![], b"DIDL".to_vec(), encode_args(("text",)).unwrap(), vec![0xff; 1000]] {
                let reason = inspect(&s, &controller_ctx(), method, &garbage).unwrap_err();
                assert!(reason.contains("do not decode"), "{method}: {reason}");
            }
        }
    }

    fn upload_arg(file_id: &str, index: u32, bytes: &[u8]) -> Vec<u8> {
        encode_args((file_id.to_string(), index, ByteBuf::from(bytes.to_vec()))).unwrap()
    }

    #[test]
    fn chunks_get_in_only_if_they_would_be_stored_and_cost_nothing_otherwise() {
        let mut s = new_state(true);
        let anyone = ctx_of(Principal::anonymous(), T0);
        let content = test_content("two-chunks.bin", files::CHUNK_BYTES + 12345);
        let (first, last) = content.split_at(files::CHUNK_BYTES);
        // anyone may upload the right chunk, a controller or not
        assert_eq!(inspect(&s, &anyone, "upload_chunk", &upload_arg("two-chunks.bin", 0, first)), Ok(()));
        assert_eq!(inspect(&s, &stranger(), "upload_chunk", &upload_arg("two-chunks.bin", 1, last)), Ok(()));
        // a wrong chunk, a wrong place, a wrong size, an unknown file: nothing gets in
        for (arg, reason) in [
            (upload_arg("two-chunks.bin", 1, first), "is 1048576 bytes, not 12345"),
            (upload_arg("two-chunks.bin", 0, &vec![0; files::CHUNK_BYTES]), "not the manifest's"),
            (upload_arg("two-chunks.bin", 5, first), "there is no chunk 5"),
            (upload_arg("nope.bin", 0, first), "not a file of this canister"),
            (upload_arg("two-chunks.bin", 0, &[]), "is 0 bytes"),
        ] {
            assert!(inspect(&s, &anyone, "upload_chunk", &arg).unwrap_err().contains(reason), "{reason}");
        }
        // what is stored is not let in a second time
        files::upload(&mut s, "two-chunks.bin", 0, first).unwrap();
        assert!(inspect(&s, &anyone, "upload_chunk", &upload_arg("two-chunks.bin", 0, first)).unwrap_err().contains("already stored"));
        assert_eq!(inspect(&s, &anyone, "upload_chunk", &upload_arg("two-chunks.bin", 1, last)), Ok(()));
        // megabytes cannot ride along with a chunk, and garbage does not decode
        let padded = upload_arg("two-chunks.bin", 1, &vec![7; files::CHUNK_BYTES + 2048]);
        assert!(inspect(&s, &anyone, "upload_chunk", &padded).unwrap_err().contains("it takes at most"));
        // not even after the right chunk: the short last one, with unread arguments behind it, would be paid for by the
        // size of the whole message
        let with_padding = |extra: usize| {
            encode_args(("two-chunks.bin".to_string(), 1u32, ByteBuf::from(last.to_vec()), ByteBuf::from(vec![0; extra]))).unwrap()
        };
        assert_eq!(inspect(&s, &anyone, "upload_chunk", &with_padding(0)), Ok(()), "an extra empty argument is nothing");
        let reason = inspect(&s, &anyone, "upload_chunk", &with_padding(UPLOAD_ENVELOPE_BYTES)).unwrap_err();
        assert!(reason.contains("it takes at most"), "{reason}");
        // (a megabyte of it is more than the decoder will skip, so that is refused for that)
        assert!(inspect(&s, &anyone, "upload_chunk", &with_padding(900_000)).is_err());
        // the longest file id still fits in the envelope
        let longest = upload_arg(&"a".repeat(64), u32::MAX, first);
        assert!(longest.len() < first.len() + UPLOAD_ENVELOPE_BYTES, "{} bytes for a chunk of {}", longest.len(), first.len());
        for garbage in [vec![], b"DIDL".to_vec(), encode_args(("two-chunks.bin",)).unwrap()] {
            assert!(inspect(&s, &anyone, "upload_chunk", &garbage).unwrap_err().contains("do not decode"));
        }
    }

    #[test]
    fn the_file_reads_are_not_let_in_as_replicated_calls() {
        let s = new_state(true);
        let request = encode_args((HttpRequest { method: "GET".into(), url: "/files/small.json".into(), headers: vec![], body: ByteBuf::new(), certificate_version: None },)).unwrap();
        for who in [stranger(), controller_ctx()] {
            assert!(inspect(&s, &who, "http_request", &request).unwrap_err().contains("is read as a query"));
            let token = encode_args((StreamingToken { file_id: "large.bin".into(), index: 1 },)).unwrap();
            assert!(inspect(&s, &who, "http_request_streaming_callback", &token).is_err());
            assert!(inspect(&s, &who, "files", &encode_args(()).unwrap()).unwrap_err().contains("is read as a query"));
        }
    }

    #[test]
    fn the_largest_proofs_fit_and_nothing_larger_gets_in() {
        let s = new_state(true);
        let anyone = ctx_of(Principal::anonymous(), T0);
        let largest = Proof {
            circuit_id: "c".repeat(64),
            proof: ByteBuf::from(vec![1; rules::MAX_PROOF_BYTES]),
            public_inputs: ByteBuf::from(vec![0; 320]),
        };
        // the largest arguments the methods take are read (and then refused for what they say, not for their size)
        let one = encode_args((u64::MAX, largest.clone())).unwrap();
        assert_eq!(inspect(&s, &anyone, "submit_proof", &one), Err("unknown request".into()));
        let three = encode_args((u64::MAX, vec![largest.clone(), largest.clone(), largest.clone()])).unwrap();
        assert_eq!(inspect(&s, &anyone, "register_document", &three), Err("unknown request".into()));
        // megabytes cannot ride along: not in a fourth proof, not in an argument the method does not read
        let four = encode_args((7u64, vec![largest.clone(), largest.clone(), largest.clone(), largest.clone()])).unwrap();
        assert!(inspect(&s, &anyone, "register_document", &four).unwrap_err().contains("it takes at most"));
        let padded = encode_args((7u64, largest, ByteBuf::from(vec![0; 1_000_000]))).unwrap();
        assert!(inspect(&s, &anyone, "submit_proof", &padded).unwrap_err().contains("it takes at most"));
    }
}
