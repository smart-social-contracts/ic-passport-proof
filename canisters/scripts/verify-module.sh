#!/usr/bin/env bash
# Check that a deployed registry canister runs the code of a commit: rebuild the commit (scripts/build.sh, which is
# reproducible) and compare the sha256 of ipp_registry.wasm with the module hash the IC reports for the canister.
#
#   verify-module.sh <canister id> [commit]
#
#   commit        a commit, tag or branch of this clone, default HEAD. It is built from a clean copy of it, so
#                 uncommitted changes do not count; it must be in the clone (`git fetch --tags`).
#   IPP_NETWORK   `ic` (default), or the URL of a local IC's gateway (http://127.0.0.1:<port>)
#
# Exit status: 0 the canister runs this commit's module, 1 it runs another module, 2 the check could not be made.
#
# READ-ONLY: dfx asks `canister info` as the anonymous principal, with its own configuration inside the build folder,
# so no identity is read or created, nothing is signed and no cycles are spent. The wasm is built under
# $IPP_BUILD/verify/<commit>, not over the $IPP_BUILD/wasm that a deployment may be using.
# Needs dfx (IPP_WITH_DFX=1 scripts/fetch-tools.sh) and the Rust toolchain of rust-toolchain.toml. Locally run it
# through canisters/sandbox.sh.
set -euo pipefail
S="$(cd "$(dirname "$0")/.." && pwd)"
R="$(cd "$S/.." && pwd)"
B="${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/canister}"

die() { echo "verify-module.sh: $*" >&2; exit 2; }

CANISTER="${1:-}"
[ -n "$CANISTER" ] || die "usage: verify-module.sh <canister id> [commit]"
NET="${IPP_NETWORK:-ic}"
command -v dfx >/dev/null || die "dfx is not on PATH (IPP_WITH_DFX=1 scripts/fetch-tools.sh fetches it)"
COMMIT="$(git -C "$R" rev-parse --verify --quiet "${2:-HEAD}^{commit}")" || die "${2:-HEAD} is not a commit of this clone (git fetch --tags?)"

V="$B/verify/$COMMIT"
rm -rf "$V"
mkdir -p "$V/src"
echo "== building $COMMIT"
git -C "$R" archive "$COMMIT" | tar -x -C "$V/src"
IPP_BUILD="$V" CARGO_TARGET_DIR="$V/target" bash "$V/src/canisters/scripts/build.sh" > "$V/build.log" 2>&1 \
  || { tail -n 30 "$V/build.log" >&2; die "the build failed (the log is $V/build.log)"; }
BUILT="$(sha256sum "$V/wasm/ipp_registry.wasm" | cut -d' ' -f1)"

echo "== asking $NET for the module hash of $CANISTER"
D="$V/dfx"
mkdir -p "$D/.config/dfx" "$D/project"
export DFX_CONFIG_ROOT="$D" DFX_CACHE_ROOT="$D"
echo '{"telemetry":"off"}' > "$D/.config/dfx/config.json"
echo '{"canisters":{}}' > "$D/project/dfx.json"
cd "$D/project"
dfx canister info --network "$NET" --identity anonymous "$CANISTER" > "$D/info.txt" 2> "$D/dfx.err" \
  || { cat "$D/dfx.err" >&2; die "dfx canister info failed"; }
ONCHAIN="$(sed -n 's/^Module hash: \(0x\)\{0,1\}//p' "$D/info.txt")"
[[ "$ONCHAIN" =~ ^[0-9a-f]{64}$ ]] || die "the canister reports no module hash (is it empty?): $(cat "$D/info.txt")"

echo "  commit    $COMMIT"
echo "  rebuilt   $BUILT"
echo "  on chain  $ONCHAIN"
if [ "$BUILT" = "$ONCHAIN" ]; then
  echo "MATCH: $CANISTER runs the module that this commit builds"
else
  echo "DIFFERENT: $CANISTER does not run the module that this commit builds (another commit, another toolchain, or not this project's code)"
  exit 1
fi
