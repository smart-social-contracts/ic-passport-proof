#!/usr/bin/env bash
# Reproduce the phase-0 canister verification measurements (PocketIC, local only).
#   ./run.sh            builds both canisters and the harness inside ./sandbox.sh, then prints JSON results
# Needs: bwrap, rustup with wasm32-unknown-unknown, ~1.5 GB free in $B.
set -euo pipefail
S="$(cd "$(dirname "$0")" && pwd)"
export B="${B:-$HOME/dev/ic-passport-proof-build/canister}"
PIC_VERSION=16.1.0
PIC_SHA256_GZ=131219d90dcf9bf6f3ed8ee02d8f55504ea24a6db382f5680675b7bd6b7ed3bf
UH_REV=689f627c39403e09e9de08a0778cbfbda71fc412   # zkVerify/ultrahonk_verifier (fixtures)
mkdir -p "$B/home/bin" "$B/dl" "$B/fx" "$B/src"
if [ ! -x "$B/home/bin/pocket-ic" ]; then
  curl -fsSL -o "$B/dl/pocket-ic.gz" "https://github.com/dfinity/pocketic/releases/download/$PIC_VERSION/pocket-ic-x86_64-linux.gz"
  echo "$PIC_SHA256_GZ  $B/dl/pocket-ic.gz" | sha256sum -c -
  gunzip -c "$B/dl/pocket-ic.gz" > "$B/home/bin/pocket-ic" && chmod +x "$B/home/bin/pocket-ic"
fi
if [ ! -d "$B/src/ultrahonk_verifier" ]; then
  git clone -q https://github.com/zkVerify/ultrahonk_verifier "$B/src/ultrahonk_verifier"
fi
git -C "$B/src/ultrahonk_verifier" checkout -q "$UH_REV"
D="$B/src/ultrahonk_verifier/tests/data"
for t in zk plain; do
  mkdir -p "$B/fx/t_$t" "$B/fx/rec_$t"
  cp "$D/$t/"* "$B/fx/t_$t/"; touch "$B/fx/t_$t/$t"
  cp "$D/recursive/valid/$t/"* "$B/fx/rec_$t/"; touch "$B/fx/rec_$t/$t"
done
[ -x "$B/venv/bin/python" ] || "$S/sandbox.sh" bash -c "python3 -m venv $B/venv && $B/venv/bin/pip install -q ic-basilisk==0.17.0"
FX=$(ls -d "$B"/fx/*/ | tr '\n' ' ')
"$S/sandbox.sh" bash -c "
  cargo build -q --release --locked --target wasm32-unknown-unknown -p verifier_rs &&
  cargo build -q --release --locked -p bench &&
  (cd py && CANISTER_CANDID_PATH=./pyverify.did $B/venv/bin/python -m basilisk pyverify src/main.py >/dev/null) &&
  POCKET_IC_BIN=$B/home/bin/pocket-ic $B/target/release/bench \
    $B/target/wasm32-unknown-unknown/release/verifier_rs.wasm $FX --py py/.basilisk/pyverify/pyverify.wasm" | sed -n '/^\[/,$p'
