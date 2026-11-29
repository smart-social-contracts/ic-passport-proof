#!/usr/bin/env bash
# Build the canister into $IPP_BUILD/wasm (run fetch-tools.sh first):
#   ipp_registry.wasm                the registry canister: the one to install
#   ipp_registry_mock_verifier.wasm  TEST DOUBLE for the tests of the registry's rules: the same code with the
#                                    `mock-verifier` feature, which checks no proof. Never deployed.
# The interface is canisters/registry/registry.did; `cargo test -p ipp_registry` (scripts/test.sh) fails if the file
# and the code differ. Locally run it through canisters/sandbox.sh.
set -euo pipefail
S="$(cd "$(dirname "$0")/.." && pwd)"
B="${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/canister}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$B/target}"
cd "$S"
mkdir -p "$B/wasm"
built="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ipp_registry.wasm"

# Both builds write the same file, so each is copied before the next. The canister is built last: what stays in the
# target folder is the real one.
cargo build -q --locked --release --target wasm32-unknown-unknown -p ipp_registry --features mock-verifier
cp "$built" "$B/wasm/ipp_registry_mock_verifier.wasm"
cargo build -q --locked --release --target wasm32-unknown-unknown -p ipp_registry
cp "$built" "$B/wasm/ipp_registry.wasm"
ls -l "$B/wasm/"
sha256sum "$B/wasm/ipp_registry.wasm"
