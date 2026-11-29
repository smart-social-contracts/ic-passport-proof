#!/usr/bin/env bash
# Build the canister wasm files into $IPP_BUILD (run fetch-tools.sh first):
#   target/wasm32-unknown-unknown/release/ipp_verifier.wasm      the verifier (Rust)
#   target/wasm32-unknown-unknown/release/ipp_mock_verifier.wasm test double for the registry tests, never deployed
#   registry/registry.wasm                                         the registry (Basilisk)
# Fails if a committed Candid file (verifier/verifier.did, registry/registry.did) is out of date.
# Locally run it through canisters/sandbox.sh.
set -euo pipefail
S="$(cd "$(dirname "$0")/.." && pwd)"
B="${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/canister}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$B/target}"
cd "$S"

cargo build -q --locked --release --target wasm32-unknown-unknown -p ipp_verifier -p ipp_mock_verifier
ls -l "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/"ipp_*verifier.wasm

if [ -f registry/src/main.py ]; then
  mkdir -p "$B/registry"
  (cd registry && \
    BASILISK_TEMPLATE_WASM="$B/dl/cpython_canister_template-0.17.0.wasm" \
    CANISTER_CANDID_PATH="$B/registry/registry.did" \
    "$B/venv/bin/python" -m basilisk registry src/main.py >"$B/registry/build.log" 2>&1) \
    || { cat "$B/registry/build.log"; exit 1; }
  cp registry/.basilisk/registry/registry.wasm "$B/registry/registry.wasm"
  if ! cmp -s "$B/registry/registry.did" registry/registry.did; then
    diff -u registry/registry.did "$B/registry/registry.did" || true
    echo "registry/registry.did is out of date: copy $B/registry/registry.did over it" >&2
    exit 1
  fi
  ls -l "$B/registry/registry.wasm"
fi
