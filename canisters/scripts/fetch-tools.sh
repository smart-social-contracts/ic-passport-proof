#!/usr/bin/env bash
# Fetch the pinned, checksummed tools the canister needs into $IPP_BUILD:
#   - PocketIC server 16.1.0 (sha256 of the release gz and of the binary);
#   - nargo and bb as circuits/TOOLCHAIN pins them, and the Noir dependencies of circuits/deps.lock, for the
#     end-to-end test's request prover (circuits/scripts/prove-request). IPP_NO_PROVER=1 skips them;
#   - with IPP_WITH_DFX=1, dfx 0.31.0 (sha256 of the release archive and of the binary), which scripts/deploy.sh
#     drives. The tests do not need it.
# The Rust crates are pinned by Cargo.lock. Locally run it through canisters/sandbox.sh. Idempotent.
set -euo pipefail
S="$(cd "$(dirname "$0")/.." && pwd)"
B="${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/canister}"

PIC_VERSION=16.1.0
PIC_SHA256_GZ=131219d90dcf9bf6f3ed8ee02d8f55504ea24a6db382f5680675b7bd6b7ed3bf
PIC_SHA256_BIN=b44e1eccd66e02328146b3e209e3403e3a3428a25d25555aca2f67500e5ae9db
DFX_VERSION=0.31.0
DFX_SHA256_TGZ=c8c89e1a7c5f42926a2c9b8a05db84037caecdb6267e19f566f2f9753d65e13b
DFX_SHA256_BIN=f39a9e59242095274c96d42f4aa8cc645e5748fc68864ed6ed6f86c31f49face

mkdir -p "$B/home/bin" "$B/dl"

ok_sha() { echo "$1  $2" | sha256sum -c --status - 2>/dev/null; }

# PocketIC server
if ! ok_sha "$PIC_SHA256_BIN" "$B/home/bin/pocket-ic"; then
  curl -fsSL -o "$B/dl/pocket-ic.gz" "https://github.com/dfinity/pocketic/releases/download/$PIC_VERSION/pocket-ic-x86_64-linux.gz"
  ok_sha "$PIC_SHA256_GZ" "$B/dl/pocket-ic.gz" || { echo "pocket-ic.gz checksum mismatch" >&2; exit 1; }
  gunzip -c "$B/dl/pocket-ic.gz" > "$B/home/bin/pocket-ic.tmp"
  ok_sha "$PIC_SHA256_BIN" "$B/home/bin/pocket-ic.tmp" || { echo "pocket-ic binary checksum mismatch" >&2; exit 1; }
  chmod +x "$B/home/bin/pocket-ic.tmp" && mv "$B/home/bin/pocket-ic.tmp" "$B/home/bin/pocket-ic"
  rm -f "$B/dl/pocket-ic.gz"
fi

# Proving toolchain for the end-to-end test
if [ "${IPP_NO_PROVER:-}" != "1" ] && [ -f "$S/../circuits/TOOLCHAIN" ]; then
  bash "$S/../circuits/install-toolchain.sh" "$B/home/bin"
  bash "$S/../circuits/deps.sh" fetch
  # bb downloads the SRS it proves with over plain http, with a client that cannot use the proxy of canisters/sandbox.sh
  # (CI_SANDBOX is set by it): put the pinned, checked one where bb looks.
  if [ "${CI_SANDBOX:-}" = 1 ]; then bash "$S/../app/prover-native/srs.sh" "$HOME/.bb-crs"; fi
fi

# dfx, for scripts/deploy.sh
if [ "${IPP_WITH_DFX:-}" = "1" ] && ! ok_sha "$DFX_SHA256_BIN" "$B/home/bin/dfx"; then
  curl -fsSL -o "$B/dl/dfx.tar.gz" "https://github.com/dfinity/sdk/releases/download/$DFX_VERSION/dfx-$DFX_VERSION-x86_64-linux.tar.gz"
  ok_sha "$DFX_SHA256_TGZ" "$B/dl/dfx.tar.gz" || { echo "dfx archive checksum mismatch" >&2; exit 1; }
  tar -xzf "$B/dl/dfx.tar.gz" -C "$B/dl" dfx
  ok_sha "$DFX_SHA256_BIN" "$B/dl/dfx" || { echo "dfx binary checksum mismatch" >&2; exit 1; }
  chmod +x "$B/dl/dfx" && mv "$B/dl/dfx" "$B/home/bin/dfx"
  rm -f "$B/dl/dfx.tar.gz"
fi

echo "tools ready in $B"
