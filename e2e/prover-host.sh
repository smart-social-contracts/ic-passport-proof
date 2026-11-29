#!/usr/bin/env bash
# Build libippprover.so for this machine (x86-64 Linux) for the end-to-end test's JVM: the crate, sources and compiler
# of the phone's library (app/prover-native), built for the host, as app/prover-native/test-host.sh does.
#   e2e/prover-host.sh <out-dir>      writes <out-dir>/libippprover.so
# Environment: as app/prover-native/env.sh (ANDROID_NDK_HOME, IPP_NATIVE_SOURCES, Rust 1.99.1 on PATH); the sources are
# fetched (and checked) into IPP_NATIVE_SOURCES first. Run it inside app/prover-native/sandbox.sh on a developer machine.
#
# Barretenberg needs the C++ headers of libstdc++ 13 (Ubuntu 24.04, as in CI). Ubuntu 22.04 has libstdc++ 12 at run time
# and gcc 11's headers, so there the build compiles against the headers of libstdc++-12-dev, the package of the runtime
# that is installed (downloaded, sha256 pinned, unpacked into the build folder, never installed), plus
# e2e/host/format_shim.hpp for the one std::format call of the source set. Nothing else differs from the CI build.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
OUT="${1:?usage: prover-host.sh <out-dir>}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

"$REPO/app/prover-native/fetch-sources.sh" "$IPP_NATIVE_SOURCES"

if [ "$(gcc -dumpversion | cut -d. -f1)" -lt 13 ]; then
  if ! grep -q '^VERSION_ID="22.04"' /etc/os-release; then
    echo "prover-host.sh: gcc $(gcc -dumpversion) is older than 13; only the Ubuntu 22.04 workaround is known" >&2
    exit 1
  fi
  DEB_URL=http://archive.ubuntu.com/ubuntu/pool/universe/g/gcc-12/libstdc++-12-dev_12.3.0-1ubuntu1~22.04.3_amd64.deb
  DEB_SHA256=250f538cb3a5dfbbb767e16cb3d840a2b113de1582bec155ea97600740a6ed1e
  X="$OUT/libstdcxx12"
  if [ ! -d "$X/usr/include/c++/12" ]; then
    curl -fsSL --retry 3 -o "$OUT/libstdcxx12.deb" "$DEB_URL"
    echo "$DEB_SHA256  $OUT/libstdcxx12.deb" | sha256sum -c - >/dev/null || { echo "libstdc++-12-dev: checksum mismatch" >&2; exit 1; }
    dpkg-deb -x "$OUT/libstdcxx12.deb" "$X"
    rm -f "$OUT/libstdcxx12.deb"
  fi
  export CXXFLAGS_x86_64_unknown_linux_gnu="-nostdinc++ -isystem $X/usr/include/c++/12 -isystem $X/usr/include/x86_64-linux-gnu/c++/12 -include $HERE/host/format_shim.hpp"
fi

. "$REPO/app/prover-native/env.sh"
cargo build --release --locked --manifest-path "$REPO/app/prover-native/Cargo.toml"
cp "$CARGO_TARGET_DIR/release/libippprover.so" "$OUT/libippprover.so.tmp"
mv "$OUT/libippprover.so.tmp" "$OUT/libippprover.so"
echo "libippprover.so (host): $(stat -c %s "$OUT/libippprover.so") bytes, sha256 $(sha256sum "$OUT/libippprover.so" | cut -d' ' -f1)"
