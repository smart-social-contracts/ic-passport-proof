#!/usr/bin/env bash
# Run all canister tests (after fetch-tools.sh and build.sh):
#   1. registry unit and property tests on host CPython (unittest + Hypothesis);
#   2. Rust host tests (the verifier's Candid file) and the PocketIC tests of both canisters.
# Measurements (instructions, cycles) are appended as JSON lines to $IPP_MEASUREMENTS if set.
# Extra arguments go to `cargo test` (e.g. a test name filter). Locally run it through canisters/sandbox.sh.
set -euo pipefail
S="$(cd "$(dirname "$0")/.." && pwd)"
B="${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/canister}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$B/target}"
cd "$S"

if [ -d registry/tests ] && [ -f registry/src/main.py ]; then
  PYTHONPATH=registry/src "$B/testvenv/bin/python" -m unittest discover -s registry/tests -t registry
fi

export POCKET_IC_BIN="$B/home/bin/pocket-ic"
export IPP_VERIFIER_WASM="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ipp_verifier.wasm"
export IPP_MOCK_VERIFIER_WASM="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ipp_mock_verifier.wasm"
export IPP_REGISTRY_WASM="$B/registry/registry.wasm"
cargo test -q --locked -p ipp_verifier -p ipp_pocketic_tests "$@" -- --test-threads="${IPP_TEST_THREADS:-4}"
