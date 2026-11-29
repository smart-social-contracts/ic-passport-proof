#!/usr/bin/env bash
# Fetch what the MRZ reader is built from, and verify it. Idempotent; needs git and curl; runs no downloaded code.
#   - the sources of Tesseract4Android at a pinned commit: Tesseract 5.5.1, Leptonica 1.85.0, libjpeg v9f, libpng 1.6.48,
#     their JNI glue and Java API (Apache-2.0 and the licences of the vendored libraries, see THIRD_PARTY_LICENSES);
#     into app/third_party/tesseract4android (not committed). The commit id covers the whole tree.
#   - the MRZ language data (Doubango tesseractMRZ, BSD-3-Clause), pinned by commit and SHA-256, into the app's assets
#     (not committed). Provenance: docs/THIRD_PARTY_DATA.md.
# Not JitPack: JitPack's rebuild of this library failed on 2026-10-20 and serves a prebuilt (BRIEF section 3).
set -euo pipefail

T4A_URL=https://github.com/adaptech-cz/Tesseract4Android
T4A_COMMIT=15c534717b1cb58261b58d4e4c1200c7f81f668c
MRZ_URL=https://raw.githubusercontent.com/DoubangoTelecom/tesseractMRZ/1e7adfecda5f3c9ae1fb12cf6b4b8c3958c63e46/tessdata_best/mrz.traineddata
MRZ_SHA256=e44f5b7a6bdd3f382ef3bfa84ee0057f5897946a84a094c26910e0a124f3a9bd

here="$(cd "$(dirname "$0")/.." && pwd)"          # app/
src="$here/third_party/tesseract4android"
data="$here/android/src/main/assets/tessdata/mrz.traineddata"

if [ "$(git -C "$src" rev-parse HEAD 2>/dev/null || true)" != "$T4A_COMMIT" ]; then
  rm -rf "$src" "$here/tesseract/.cxx" "$here/tesseract/build"
  mkdir -p "$src"
  git -C "$src" init -q
  git -C "$src" remote add origin "$T4A_URL"
  # Only the library: the repository also holds a 23 MB test model and a sample app.
  git -C "$src" sparse-checkout init --cone
  git -C "$src" sparse-checkout set tesseract4android/src/main tesseract4android/build.gradle LICENSE
  git -C "$src" fetch -q --depth 1 --filter=blob:none origin "$T4A_COMMIT"
  git -C "$src" checkout -q FETCH_HEAD
fi
[ "$(git -C "$src" rev-parse HEAD)" = "$T4A_COMMIT" ] || { echo "Tesseract4Android is not at $T4A_COMMIT" >&2; exit 1; }
# The build writes generated headers into the source tree (version.h, config_auto.h, endianness.h). They are not
# cleaned away here: CMake's cached configuration would not write them again.

if ! echo "$MRZ_SHA256  $data" | sha256sum -c - >/dev/null 2>&1; then
  mkdir -p "$(dirname "$data")"
  curl -fsSL --retry 3 --retry-delay 5 -o "$data" "$MRZ_URL"
  echo "$MRZ_SHA256  $data" | sha256sum -c - >/dev/null || { echo "mrz.traineddata does not match its SHA-256" >&2; rm -f "$data"; exit 1; }
fi
echo "tesseract sources and MRZ data ready"
