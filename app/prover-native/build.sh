#!/usr/bin/env bash
# Build libippprover.so for arm64-v8a from source, check it, and print its size and sha256.
#   app/prover-native/build.sh [jniLibs-dir]      (environment: see env.sh)
# The library goes to <jniLibs-dir>/arm64-v8a/. The default, app/prover-native/out/jniLibs, is where the app's
# Gradle build takes it from. It is already stripped (by the NDK's linker); Gradle does not strip it again.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out/jniLibs}/arm64-v8a"
. "$HERE/env.sh"

cargo build --release --locked --target aarch64-linux-android --manifest-path "$HERE/Cargo.toml"
mkdir -p "$OUT"
cp "$CARGO_TARGET_DIR/aarch64-linux-android/release/libippprover.so" "$OUT/libippprover.so"
"$HERE/check-so.sh" "$OUT/libippprover.so"
echo "libippprover.so: $(stat -c %s "$OUT/libippprover.so") bytes, sha256 $(sha256sum "$OUT/libippprover.so" | cut -d' ' -f1)"
