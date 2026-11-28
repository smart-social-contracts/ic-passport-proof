#!/usr/bin/env bash
# Phase-0 proving spike, step 1: fetch pinned toolchains, circuits and published keys into the build
# dir, checking every download against a recorded sha256. Idempotent: skips what is already there.
#   bash spikes/proving/setup.sh
# Disk: ~1.6 GB (Rarimo's 694 MB zkey, zig 380 MB, bb/nargo/rapidsnark, circuits repos, node_modules).
# Third-party code (npm) runs only inside sandbox.sh. Downloads are data until verified.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
B=/home/user/dev/ic-passport-proof-build/prove
mkdir -p "$B"/{tools/bin,src,home/bin,logs,work,dl,scripts}

fetch() { # url dest sha256
  local url=$1 dest=$2 sum=$3
  if [ -f "$dest" ] && echo "$sum  $dest" | sha256sum -c --quiet 2>/dev/null; then return 0; fi
  mkdir -p "$(dirname "$dest")"
  curl -sSL --fail -o "$dest.part" "$url"
  echo "$sum  $dest.part" | sha256sum -c --quiet || { echo "CHECKSUM MISMATCH: $url" >&2; rm -f "$dest.part"; exit 1; }
  mv "$dest.part" "$dest"
}

GH=https://github.com RR=https://github.com/rarimo/passport-zk-circuits/releases/download
cd "$B/tools"
# Barretenberg 6.0.0 (zkpassport/circuits pins bb.js 6.0.0); digests from the GitHub release API
if [ ! -x bin/bb ]; then
  fetch $GH/AztecProtocol/barretenberg/releases/download/v6.0.0/barretenberg-amd64-linux.tar.gz \
    "$B/dl/bb/barretenberg-amd64-linux.tar.gz" 6a310ede6457cf47e6dcf11f8d6b59dd709328c272a70c03afb1417c5a798b67
  tar xzf "$B/dl/bb/barretenberg-amd64-linux.tar.gz" -C bin
fi
if [ ! -f android-bb/libbb-external.a ]; then
  fetch $GH/AztecProtocol/barretenberg/releases/download/v6.0.0/barretenberg-static-arm64-android.tar.gz \
    "$B/dl/bb-android/barretenberg-static-arm64-android.tar.gz" f861c899bc617807b3b55dddbf0e88cb80297e356831ca813f32b3c3115112d3
  mkdir -p android-bb; tar xzf "$B/dl/bb-android/barretenberg-static-arm64-android.tar.gz" -C android-bb
fi
# Noir 1.0.0 (zkpassport/circuits pins noir_js 1.0.0 and NOIR_VERSION 1.0.0 in CI)
if [ ! -x bin/nargo ]; then
  fetch $GH/noir-lang/noir/releases/download/v1.0.0/noir-x86_64-unknown-linux-gnu.tar.gz \
    "$B/dl/nargo/noir-x86_64-unknown-linux-gnu.tar.gz" a62f5b44a6db8ca8f0c20f841aa788ea56776e5aaf2ebd672c02dcf397901264
  tar xzf "$B/dl/nargo/noir-x86_64-unknown-linux-gnu.tar.gz" -C bin ./nargo ./noir-execute ./noir-inspector
fi
# rapidsnark: v0.0.8 for Android (digest from the release API); v0.0.7 for this host, because the
# v0.0.8 x86_64 build needs GLIBCXX_3.4.32 (Ubuntu 22.04 has 3.4.30). v0.0.7 has no published digest:
# the sha256 below is what we downloaded on 28 Nov 2026.
if [ ! -d android-rapidsnark ]; then
  fetch $GH/iden3/rapidsnark/releases/download/v0.0.8/rapidsnark-android-arm64-v0.0.8.zip \
    "$B/dl/rapidsnark/rapidsnark-android-arm64-v0.0.8.zip" 2e306704fe1b900261006ec41a7bef92bb3f94839c9989eff5058b133f5dc642
  mkdir -p android-rapidsnark; (cd android-rapidsnark && unzip -q "$B/dl/rapidsnark/rapidsnark-android-arm64-v0.0.8.zip")
fi
if [ ! -d rapidsnark-linux-x86_64-v0.0.7 ]; then
  fetch $GH/iden3/rapidsnark/releases/download/v0.0.7/rapidsnark-linux-x86_64-v0.0.7.zip \
    "$B/dl/rapidsnark/rapidsnark-linux-x86_64-v0.0.7.zip" c9ef0d63f652769fafe9f85aa978b86750a589d2a937b8dd13f7f07b6c604eb6
  unzip -q "$B/dl/rapidsnark/rapidsnark-linux-x86_64-v0.0.7.zip"
fi
ln -sf ../rapidsnark-linux-x86_64-v0.0.7/bin/prover bin/rapidsnark-prover
ln -sf ../rapidsnark-linux-x86_64-v0.0.7/bin/verifier bin/rapidsnark-verifier
# zig 0.15.1 (LLVM 20): libbb-external.a for Android is built with zig's clang 20.1.2 and libc++,
# so the phone driver has to be linked with zig too (NDK r27's libc++ is LLVM 18 and does not link)
if [ ! -x zig-x86_64-linux-0.15.1/zig ]; then
  fetch https://ziglang.org/download/0.15.1/zig-x86_64-linux-0.15.1.tar.xz \
    "$B/dl/zig/zig-x86_64-linux-0.15.1.tar.xz" c61c5da6edeea14ca51ecd5e4520c6f4189ef5250383db33d01848293bfafe05
  tar xJf "$B/dl/zig/zig-x86_64-linux-0.15.1.tar.xz" && rm "$B/dl/zig/zig-x86_64-linux-0.15.1.tar.xz"
fi
# Aztec ceremony G2 point (the G1 points come from bb's own verified download into $B/home/.bb-crs)
fetch https://crs.aztec.network/g2.dat "$B/dl/crs/g2.dat" 01797bfc4de5a96f0e516a9ea4537d18786dc30cb991aca4274c95822b69c32f
# Rarimo published Groth16 artefacts (zkey, wasm, vkey): registerIdentity RSA-2048/SHA-256 variant
# from release v0.2.14 (digest from the release API) and queryIdentity from v0.1.2-query (no
# published digest; sha256 recorded on 28 Nov 2026)
mkdir -p "$B/work/rarimo" && cd "$B/work/rarimo"
if [ ! -f registerIdentity_1_256_3_5_576_248_NA.dev/circuit_final.zkey ]; then
  fetch $RR/v0.2.14/registerIdentity_1_256_3_5_576_248_NA.dev.zip \
    "$B/dl/rarimo/registerIdentity_1_256_3_5_576_248_NA.dev.zip" 331f084e973cf3a92b8a2fc414e775d16c5b0472b4db01f20ac0234c8d9b0923
  unzip -q -o "$B/dl/rarimo/registerIdentity_1_256_3_5_576_248_NA.dev.zip" && rm "$B/dl/rarimo/registerIdentity_1_256_3_5_576_248_NA.dev.zip"
fi
if [ ! -f queryIdentity.dev/circuit_final.zkey ]; then
  fetch $RR/v0.1.2-query/queryIdentity.dev.zip \
    "$B/dl/rarimo/queryIdentity.dev.zip" 23ce365096f1153793f258a746aa2c4b5dead1372c2ffcff22fd37c5ece7b611
  unzip -q -o "$B/dl/rarimo/queryIdentity.dev.zip" -x '__MACOSX/*'
fi
# the zkey we measured: sha256 b6c00d636b788fe863c0fb2c3ae639124a8ec495f6e9e3f3ae8b91d59c69192a (693,790,350 bytes)

# circuits at the commits we measured
clone() { # url dir commit
  [ -d "$B/src/$2/.git" ] || git clone -q "$1" "$B/src/$2"
  git -C "$B/src/$2" checkout -q "$3"
}
clone https://github.com/zkpassport/circuits zkpassport-circuits 2e0bcec3a835921d137a6d5c5256f33ffc29ac14
clone https://github.com/rarimo/passport-zk-circuits rarimo-circuits 7e2c2e618e931aa080d5fbf1dbc4ecbd9c620dde

# our own glue, copied in (the sandbox cannot see the worktree)
cp "$HERE"/rarimo/*.js "$HERE"/phone/*.cpp "$HERE"/phone/*.c "$B/scripts/"
mkdir -p "$B/work/zkp-node" "$B/work/aa"
cp "$HERE"/zkpassport/{package.json,package-lock.json,gen.ts} "$B/work/zkp-node/"
cp -r "$HERE"/aa/. "$B/work/aa/"
[ -d "$B/work/zkp-node/node_modules" ] || \
  bash "$HERE/sandbox.sh" bash -c "cd $B/work/zkp-node && npm ci --ignore-scripts --no-audit --no-fund"
echo "setup done: $(du -sh "$B" | cut -f1) in $B"
