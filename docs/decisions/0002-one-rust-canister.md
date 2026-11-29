# 0002: One Rust canister

**Status:** decided by the maintainer on 29 Nov 2026. It replaces point 4 of [decision 0001](0001-stack.md) and
requirement R17 of the brief ("Basilisk preferred").

## Decision

The registry and the proof verifier are **one canister, written in Rust**. A proof is verified by a function call
inside `submit_proof` and `register_document`. The Basilisk (Python) registry and the separate Rust verifier canister
are gone.

The interface that apps and requesters use is unchanged (`canisters/registry/registry.did`): every method, record and
variant they read is as it was, so the Android app and the requester SDK need no change.

## Why

Phase 1 was built as R17 expected, a Basilisk registry calling a small Rust verifier, and measured. It worked, and
these are the reasons to leave it:

- **One thing to deploy and to govern.** One canister id, one set of controllers, one upgrade, one change log. With
  two canisters the verifier had to be told who its client is (`set_clients`), the registry who its verifier is (an
  install argument that could not be changed), and a deployment was two installs wired together in the right order.
- **No call between canisters in the middle of a verification.** The registry had to mark a request `Verifying`,
  lock its nullifier, call the verifier, and undo all of that if the call failed, was slow, or the registry trapped
  after the answer: a 5-minute takeover rule for requests and locks that stayed stuck. This was the hardest code of
  the registry, and none of it exists now: a call is one message, which runs to its end or changes nothing.
- **Cost.** Python on Wasm paid about 8M instructions for one Poseidon2 hash, so everything the registry did besides
  calling the verifier cost as much as a second verification. Measured on PocketIC 16.1.0 (13-node subnet), end to
  end with real proofs:

  | | Two canisters | One Rust canister |
  |---|---:|---:|
  | `register_document` (3 proofs), cycles | 1.0–1.15B | 0.75B |
  | `submit_proof` (1 proof), cycles | 0.28–0.30B | 0.23–0.24B |
  | `create_request`, cycles | 48M | 14M |
  | `propose_update` of 150 real CSCA certificates, instructions | 12.0B | 0.88B |
  | `apply_update` of those, instructions | 1.5B | 0.20B |
  | Wasm | 6.0 MB + 2.6 MB | 3.3 MB |

  A verification itself costs what it did (about 210M instructions): it was Rust before. What went away is the
  Python around it and the call between the canisters. A part of the trust-anchor bootstrap, which used 12B of the
  40B instructions a call may use, now uses under 1B.
- **One language for what is security-critical on chain**, with the compiler checking the state's types, and the
  whole canister testable on the host in seconds.

What it costs: Basilisk is this organisation's own CDK, and this project no longer shows it in use; and the registry's
rules, which were 2,700 lines of Python with 102 host tests, had to be ported (below).

## How the port is held to what was there

- **crypto-py stays the reference implementation** of every encoding (Poseidon2, the trees, the CSCA leaf, the
  request identifiers, the public-input layouts, the state codes). The Rust code is tested against values that
  crypto-py computed (`canisters/registry/tests/vectors/crypto-py.json`, regenerated and compared in CI) and that the
  circuits computed (`crypto-py/tests/vectors/noir.json`), never against its own.
- **What the Python registry read from certificates and proposals is recorded**: the fields of 163 certificates (150
  of them real CSCAs), of 4,383 single-byte changes of seven of them, and the outcome of 68 proposals with their
  error texts (`registry-python.json`, written once before the Python code was removed). The Rust reader gives the
  same answer for each. Applied to the 697 real CSCAs of 28 Nov 2026, both give the same `csca_root`.
- **The PocketIC tests are the behaviour contract.** They were adapted only where they were about the two canisters
  (the pull request lists each changed assertion).

## What changed for whoever deploys or governs

- The install argument is `record { test_mode; requesters }`: there is no verifier to name.
- `set_vk`, `remove_vk`, `vkeys` and `vk` are methods of the registry; `set_clients` and `clients` are gone. Key
  changes are entries of the registry's one change log (`set_vk`, `remove_vk`).
- `verify` is for controllers only: to check one proof against a stored key.
- `canisters/scripts/deploy.sh` does a whole deployment for a final controller that signs once (canisters/README.md).

## Consequences to know

- **`Verifying` is never observed**, and `status().verifier` is the registry's own id. Both stay in the interface so
  that clients written for two canisters still decode the answers.
- **A trap during verification undoes the whole call**, the counted attempt included. With two canisters a trap of
  the verifier counted as an attempt. So if a proof existed that makes the verifier trap, sending it would be free
  and unlimited for any open request. The verifier returns errors for malformed proofs (tested by changing every word
  of a valid proof), and no such proof is known; the residual risk is in docs/THREAT_MODEL.md, T8.
- **Poseidon2's permutation is Noir's code, copied, not Noir's crate.** The crate (`bn254_blackbox_solver` 1.0.0, the
  one nargo 1.0.0 uses) cannot be linked into a canister: through the ECDSA curves of the ACVM it depends on, it
  brings `getrandom`'s browser backend, whose wasm-bindgen imports the IC refuses at install, and over a hundred
  more crates. So
  its 100 lines are vendored over arkworks' BN254 field (which the verifier already uses), and the crate is a
  dev-dependency: a test holds the copy to it on a thousand states. No other cryptography is written here: SHA-256,
  the field arithmetic and the proof verification are crates.
- **There is no upgrade from the Basilisk registry.** It was never deployed. The new canister's state is in stable
  memory from the start (`canisters/registry/src/state.rs` has the layout), and an upgrade test covers every memory.
