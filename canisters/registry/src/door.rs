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
//! - the queries, which anyone may also send as replicated calls for a certified answer (the app does, for
//!   `request_info`), with arguments of at most 1 KiB;
//! - no other method name.
//!
//! This is an optimisation, not the check: the IC does not run it for calls from other canisters, and the methods
//! check everything again.
use candid::utils::{decode_args_with_config, ArgumentDecoder};
use candid::DecoderConfig;

use crate::rules::{self, Ctx};
use crate::state::State;
use crate::types::{ApiResult, Proof};

/// Updates that only controllers may call.
const CONTROLLER_METHODS: [&str; 7] =
    ["propose_update", "apply_update", "add_requester", "remove_requester", "set_vk", "remove_vk", "verify"];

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

/// The most a query or `create_request` (whose scope is at most 256 bytes) is given.
const SMALL_ARGUMENT_BYTES: usize = 1024;
/// The most one `Proof` can take in an argument: the largest proof, and room for its circuit id, its public inputs
/// and the encoding.
const PROOF_ARGUMENT_BYTES: usize = rules::MAX_PROOF_BYTES + 1024;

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
    use crate::types::RequestSpec;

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
            if is_query {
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
            if is_query {
                // not even a controller's oversized query gets in: nothing needs it
                assert_eq!(inspect(&s, &stranger(), &method, &at_the_limit), Ok(()), "{method}");
                assert!(inspect(&s, &controller_ctx(), &method, &over).unwrap_err().contains("at most 1024"), "{method}");
            }
        }
        let spec = RequestSpec { scope: "s".repeat(256), mask: 0, min_age: 0, expires_at_ns: T0 + 1 };
        let arg = encode_args((spec,)).unwrap();
        assert!(arg.len() < SMALL_ARGUMENT_BYTES / 2, "the longest scope fits with room to spare");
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
