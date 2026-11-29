#!/usr/bin/env bash
# Fetch the pinned, checksummed tools the canisters need into $IPP_BUILD:
#   - PocketIC server 16.1.0 (sha256 of the release gz and of the binary);
#   - a venv with Basilisk 0.17.0 (pip --require-hashes) and its CPython canister template (sha256);
#   - a venv with the Python test dependencies (Hypothesis; pip --require-hashes);
#   - nargo and bb as circuits/TOOLCHAIN pins them, and the Noir dependencies of circuits/deps.lock, for the
#     end-to-end test's request prover (circuits/scripts/prove-request). IPP_NO_PROVER=1 skips them.
# Locally run it through canisters/sandbox.sh (pip runs third-party code). Idempotent.
set -euo pipefail
S="$(cd "$(dirname "$0")/.." && pwd)"
B="${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/canister}"
PY="${IPP_PYTHON:-python3}"

PIC_VERSION=16.1.0
PIC_SHA256_GZ=131219d90dcf9bf6f3ed8ee02d8f55504ea24a6db382f5680675b7bd6b7ed3bf
PIC_SHA256_BIN=b44e1eccd66e02328146b3e209e3403e3a3428a25d25555aca2f67500e5ae9db
BASILISK_VERSION=0.17.0
BASILISK_TEMPLATE_SHA256=3a73d2eae0e24c1dc289e8de786a4a5486b32bd85f4e3866f2ece37040860595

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

# Basilisk CDK
[ -x "$B/venv/bin/python" ] || "$PY" -m venv "$B/venv"
"$B/venv/bin/python" -m pip install -q --disable-pip-version-check --require-hashes --no-deps -r "$S/scripts/requirements-basilisk.txt"
have=$("$B/venv/bin/python" -c 'import basilisk; print(basilisk.__version__)')
[ "$have" = "$BASILISK_VERSION" ] || { echo "Basilisk $have installed, want $BASILISK_VERSION" >&2; exit 1; }

# Basilisk's CPython canister template. Basilisk would download it itself and check a .sha256 file only if the
# release has one (v0.17.0 has none), so it is fetched and pinned here and passed in as BASILISK_TEMPLATE_WASM.
T="$B/dl/cpython_canister_template-$BASILISK_VERSION.wasm"
if ! ok_sha "$BASILISK_TEMPLATE_SHA256" "$T"; then
  curl -fsSL -o "$T.tmp" "https://github.com/smart-social-contracts/basilisk/releases/download/v$BASILISK_VERSION/cpython_canister_template.wasm"
  ok_sha "$BASILISK_TEMPLATE_SHA256" "$T.tmp" || { echo "Basilisk template checksum mismatch" >&2; rm -f "$T.tmp"; exit 1; }
  mv "$T.tmp" "$T"
fi

# Python test dependencies
[ -x "$B/testvenv/bin/python" ] || "$PY" -m venv "$B/testvenv"
"$B/testvenv/bin/python" -m pip install -q --disable-pip-version-check --require-hashes -r "$S/scripts/requirements-test.txt"

# Proving toolchain for the end-to-end test
if [ "${IPP_NO_PROVER:-}" != "1" ] && [ -f "$S/../circuits/TOOLCHAIN" ]; then
  bash "$S/../circuits/install-toolchain.sh" "$B/home/bin"
  bash "$S/../circuits/deps.sh" fetch
fi

echo "tools ready in $B"
