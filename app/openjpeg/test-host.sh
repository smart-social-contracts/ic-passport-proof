#!/usr/bin/env bash
# Host test of the JPEG 2000 decoder: builds libippjp2.so for this machine from the same CMake file and the same sources
# the APK's library is built from, and runs it through its JNI function on a JVM, with the made-up face pictures of
# tools/synthetic-passport/faces. What it shows that the unit tests of the app cannot: that the decoder gives back the
# pixels of a lossless picture exactly, that the size it chooses is the one Thumbnail.sampleSize says, that it refuses
# what is too large or damaged without crashing, and that the library exports nothing but its one JNI function.
#   app/openjpeg/test-host.sh <work-dir>
# Needs: gcc, make, cmake (the SDK's is fine), a JDK (javac, java), nm; app/tools/fetch-openjpeg.sh run before.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORK="${1:?usage: test-host.sh <work-dir>}"
CMAKE="${CMAKE:-$(command -v cmake || true)}"
[ -n "$CMAKE" ] || CMAKE="$(ls "${ANDROID_HOME:-/nonexistent}"/cmake/*/bin/cmake 2>/dev/null | head -1)"
[ -x "$CMAKE" ] || { echo "no cmake found: put one on PATH or set CMAKE" >&2; exit 1; }

rm -rf "$WORK"
mkdir -p "$WORK/build" "$WORK/classes"
"$CMAKE" -S "$HERE/src/main/cpp" -B "$WORK/build" -G "Unix Makefiles" -DCMAKE_BUILD_TYPE=Release >/dev/null
"$CMAKE" --build "$WORK/build" --parallel 2 >/dev/null

# Nothing of OpenJPEG, and nothing else, is visible from outside the library.
exported="$(nm -D --defined-only "$WORK/build/libippjp2.so" | awk '{print $3}')"
[ "$exported" = "Java_org_smartsocialcontracts_passportproof_jp2_Jpeg2000_decode" ] \
  || { echo "libippjp2.so exports: $exported" >&2; exit 1; }

javac -d "$WORK/classes" "$HERE/src/main/java/org/smartsocialcontracts/passportproof/jp2/Jpeg2000.java" "$HERE/tests/JniSmoke.java"
java -Djava.library.path="$WORK/build" -cp "$WORK/classes" JniSmoke "$REPO/tools/synthetic-passport/faces" "$HERE/fuzz/regressions"
echo "host test of the JPEG 2000 decoder passed"
