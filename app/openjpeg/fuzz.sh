#!/usr/bin/env bash
# A libFuzzer run (AddressSanitizer and UBSan) through the photo decoder's own function, decode() of jpeg2000.c, built from the
# same sources as the APK's library. It starts from the made-up faces of tools/synthetic-passport/faces and the markers of
# fuzz/jpeg2000.dict, and stops at the first crash (the input is kept in <work-dir>/crashes).
#   app/openjpeg/fuzz.sh <work-dir> [seconds]
# Needs a clang with libFuzzer for this machine (CLANG; the host clang of the NDK will do), cmake (CMAKE) and make, and a JDK for jni.h
# (JAVA_HOME). Run it through app/tools/sandbox.sh: it compiles and runs third-party code. Not part of CI: it takes minutes.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORK="${1:?usage: fuzz.sh <work-dir> [seconds]}"
SECONDS_TO_RUN="${2:-600}"
CLANG="${CLANG:?set CLANG to a clang with libFuzzer: the host clang of the NDK, toolchains/llvm/prebuilt/linux-x86_64/bin/clang, will do}"
CMAKE="${CMAKE:-$(command -v cmake || true)}"
[ -x "$CMAKE" ] || { echo "no cmake found: put one on PATH or set CMAKE" >&2; exit 1; }

rm -rf "$WORK"
mkdir -p "$WORK/build" "$WORK/corpus" "$WORK/crashes"
# Not the "function" check of UBSan: OpenJPEG calls its codec functions through pointers of another type on every decode (openjpeg.c),
# which stops every run at its first call and says nothing about memory.
sanitize="-fsanitize=address,undefined,fuzzer-no-link -fno-sanitize=function -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g -O1"
# libFuzzer is C++: the linker needs the system's libstdc++, which clang (the NDK's does not know this machine's gcc) may not find.
cxx_directory="$(dirname "$(c++ -print-file-name=libstdc++.so)")"
"$CMAKE" -S "$HERE/src/main/cpp" -B "$WORK/build" -G "Unix Makefiles" -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_COMPILER="$CLANG" \
  -DCMAKE_C_FLAGS="$sanitize" -DCMAKE_EXE_LINKER_FLAGS="-L$cxx_directory" -DIPP_FUZZ=ON >/dev/null
"$CMAKE" --build "$WORK/build" --target fuzz_decode --parallel 2 >/dev/null

cp "$REPO"/tools/synthetic-passport/faces/*.jp2 "$REPO"/tools/synthetic-passport/faces/*.j2k "$WORK/corpus/"
export ASAN_OPTIONS=allocator_may_return_null=1:detect_leaks=1:abort_on_error=0
# A stack with names in it: llvm-symbolizer next to the clang that built it.
export ASAN_SYMBOLIZER_PATH="$(dirname "$CLANG")/llvm-symbolizer"
export UBSAN_OPTIONS=print_stacktrace=1
# Inputs larger than the decoder takes are refused at once and teach nothing; the largest fixture is 62 KB.
"$WORK/build/fuzz_decode" -max_total_time="$SECONDS_TO_RUN" -max_len=100000 -rss_limit_mb=2048 -timeout=20 \
  -dict="$HERE/fuzz/jpeg2000.dict" -artifact_prefix="$WORK/crashes/" "$WORK/corpus"
echo "fuzzing finished without a crash"
