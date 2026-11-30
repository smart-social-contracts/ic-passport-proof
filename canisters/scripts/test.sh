#!/usr/bin/env bash
# Run all canister tests (after fetch-tools.sh and build.sh):
#   1. the vectors the Rust code is tested against are what crypto-py, the reference implementation, computes now,
#      and the manifest of the synthetic test files is what scripts/files-manifest writes;
#   2. the registry's host tests (the encodings against those vectors, the rules, the Candid file);
#   3. the PocketIC tests, including the end-to-end test with real proofs.
# Measurements (instructions, cycles) are appended as JSON lines to $IPP_MEASUREMENTS if set.
# Extra arguments go to `cargo test` (e.g. a test name filter). Locally run it through canisters/sandbox.sh.
set -euo pipefail
S="$(cd "$(dirname "$0")/.." && pwd)"
B="${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/canister}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$B/target}"
cd "$S"

"${IPP_PYTHON:-python3}" -I registry/tests/vectors/generate.py --check
"${IPP_PYTHON:-python3}" -I scripts/files-manifest check-fixture

export POCKET_IC_BIN="$B/home/bin/pocket-ic"
export IPP_REGISTRY_WASM="$B/wasm/ipp_registry.wasm"
export IPP_REGISTRY_MOCK_WASM="$B/wasm/ipp_registry_mock_verifier.wasm"
cargo test -q --locked -p ipp_registry -p ipp_pocketic_tests "$@" -- --test-threads="${IPP_TEST_THREADS:-4}"
# The test of the app's real files (pocketic_tests/tests/files.rs) is ignored, because it needs them: a folder with the
# 98 files (the output of circuits/scripts/build-app-assets, and the two SRS files). With IPP_FILES_DIR set it runs.
if [ -n "${IPP_FILES_DIR:-}" ]; then
  cargo test -q --locked -p ipp_pocketic_tests --test files -- --ignored --test-threads=1
fi
