#!/usr/bin/env bash
# Checks on a built libippprover.so that need no phone. Fails on the first one that does not hold.
#   app/prover-native/check-so.sh <libippprover.so>      (needs ANDROID_NDK_HOME for llvm-nm and llvm-readelf)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SO="${1:?usage: check-so.sh <libippprover.so>}"
KOTLIN="$HERE/../android/src/main/kotlin/org/smartsocialcontracts/passportproof/prover/NativeProver.kt"
llvm="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
fail() { echo "check-so: FAIL: $*" >&2; exit 1; }

# It exports the JNI functions NativeProver.kt declares, and nothing else. (The one exception is a function the
# blake3 crate exports from Rust for its own NEON code in C.)
declared=$(sed -n 's/^ *external fun \([A-Za-z0-9]*\)(.*/Java_org_smartsocialcontracts_passportproof_prover_NativeProver_\1/p' "$KOTLIN" | sort)
exported=$("$llvm/llvm-nm" --dynamic --defined-only --format=just-symbols "$SO" | grep -vx blake3_compress_in_place_portable | sort)
[ -n "$declared" ] && [ "$exported" = "$declared" ] || fail "exports [$exported] are not NativeProver.kt's [$declared]"

# R2: it cannot open a connection. Barretenberg's SRS download is compiled out (build.rs, cpp/shim.cpp).
imports=$("$llvm/llvm-nm" --dynamic --undefined-only --format=just-symbols "$SO" | sed 's/@.*//')
network=$(grep -x -E 'socket|socketpair|connect|bind|listen|accept4?|send|sendto|sendmsg|sendmmsg|recv|recvfrom|recvmsg|recvmmsg|getaddrinfo|gethostby.*|android_getaddrinfo.*|res_.*' <<<"$imports" || true)
[ -z "$network" ] || fail "it imports network functions: $network"

dynamic=$("$llvm/llvm-readelf" --dynamic-table "$SO")
# R12: the only libraries it loads are Android's own. The C++ runtime is linked in.
needed=$(sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' <<<"$dynamic" | sort | tr '\n' ' ')
[ "$needed" = "libc.so libdl.so libm.so " ] || fail "it needs '$needed'"
# Gradle is told not to strip it, so it must come stripped: no symbol table, no debug sections.
"$llvm/llvm-readelf" --section-headers "$SO" | grep -E '\.symtab|\.debug_' && fail "it is not stripped"
# R10: no build id, which would differ between two builds.
# Read the notes first: `readelf | grep -q` under pipefail reads as "no match" if readelf is cut off when grep stops.
notes="$("$llvm/llvm-readelf" --notes "$SO")"
grep -q 'Build ID' <<< "$notes" && fail "it has a build id"
# Android 15 devices with 16 KiB pages load only libraries aligned for them.
"$llvm/llvm-readelf" --program-headers "$SO" | awk '$1 == "LOAD" && $NF != "0x4000" { bad = 1 } END { exit bad }' \
  || fail "a LOAD segment is not 16 KiB aligned"
echo "check-so: OK ($SO)"
