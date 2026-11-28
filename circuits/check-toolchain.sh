#!/usr/bin/env bash
# Prove the tiny toolchain_check circuit with the nargo and bb on PATH and check the proof with the verifier
# crate the canister uses. It fails when the pair pinned in TOOLCHAIN and the verifier drift apart.
#   circuits/check-toolchain.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/TOOLCHAIN"
OUT="$HERE/target/toolchain_check"

nargo --version | grep -qx "nargo version = $NARGO_VERSION" || { echo "nargo is not $NARGO_VERSION" >&2; exit 1; }
[ "$(bb --version)" = "$BB_VERSION" ] || { echo "bb is not $BB_VERSION" >&2; exit 1; }

cd "$HERE"
nargo execute --package toolchain_check
mkdir -p "$OUT"
bb write_vk -t evm -b target/toolchain_check.json -o "$OUT"
bb prove -t evm -b target/toolchain_check.json -w target/toolchain_check.gz -k "$OUT/vk" -o "$OUT"
bb verify -t evm -k "$OUT/vk" -p "$OUT/proof" -i "$OUT/public_inputs"

verifier_check() {
  cargo run --quiet --release --locked --manifest-path "$HERE/verifier-check/Cargo.toml" -- "$@"
}
verifier_check "$OUT/vk" "$OUT/proof" "$OUT/public_inputs"

# The public inputs are (salt, hash). The same proof with another salt must be rejected.
{ head -c 31 /dev/zero; printf '\003'; tail -c 32 "$OUT/public_inputs"; } > "$OUT/tampered_public_inputs"
if verifier_check "$OUT/vk" "$OUT/proof" "$OUT/tampered_public_inputs"; then
  echo "the verifier accepted a tampered public input" >&2
  exit 1
fi
echo "toolchain check passed: nargo $NARGO_VERSION, bb $BB_VERSION, verifier $VERIFIER_REV"
