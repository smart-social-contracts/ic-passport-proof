#!/usr/bin/env bash
# Fetch what the photo reader decodes JPEG 2000 with, and verify it. Idempotent; needs git; runs no downloaded code.
#   - OpenJPEG v2.5.4 (BSD-2-Clause, https://www.openjpeg.org), at its tag's commit, into app/third_party/openjpeg (not
#     committed). The commit id covers the tree; the sha256 below covers every file of it (the sorted `sha256sum` lines
#     of the files outside .git, as app/prover-native/fetch-sources.sh does), so a rewritten tag or a git that serves
#     something else is caught either way. Only the library, its CMake helpers and the licence are fetched: the command
#     line tools, the Java and JPIP parts, the test data and the third-party image libraries are never built.
# Not a release tarball from GitHub: those archives are made on request and their bytes are not promised to stay the same.
set -euo pipefail

# The commit of the tag v2.5.4.
OPENJPEG_URL=https://github.com/uclouvain/openjpeg
OPENJPEG_COMMIT=6c4a29b00211eb0430fa0e5e890f1ce5c80f409f
OPENJPEG_SHA256=0956952667076ddb631d7bc63f44c2e64f7761e9049e7c08997c936dd7184f56
OPENJPEG_DIRECTORIES="cmake src/lib/openjp2"

here="$(cd "$(dirname "$0")/.." && pwd)"          # app/
src="$here/third_party/openjpeg"

# One hash for a checkout: the sha256 of the sorted `sha256sum` lines of every file outside .git.
tree_sha256() {
  (cd "$1" && find . -path ./.git -prune -o -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)
}

if [ "$(git -C "$src" rev-parse HEAD 2>/dev/null || true)" != "$OPENJPEG_COMMIT" ]; then
  rm -rf "$src" "$here/openjpeg/.cxx" "$here/openjpeg/build"
  mkdir -p "$src"
  git -C "$src" init -q
  git -C "$src" remote add origin "$OPENJPEG_URL"
  git -C "$src" sparse-checkout init --cone
  # shellcheck disable=SC2086  # the directories are separate arguments
  git -C "$src" sparse-checkout set $OPENJPEG_DIRECTORIES
  git -C "$src" fetch -q --depth 1 --filter=blob:none origin "$OPENJPEG_COMMIT"
  git -C "$src" -c advice.detachedHead=false checkout -q FETCH_HEAD
fi
[ "$(git -C "$src" rev-parse HEAD)" = "$OPENJPEG_COMMIT" ] || { echo "OpenJPEG is not at $OPENJPEG_COMMIT" >&2; exit 1; }
got="$(tree_sha256 "$src")"
[ "$got" = "$OPENJPEG_SHA256" ] || { echo "OpenJPEG hashes to $got, this script says $OPENJPEG_SHA256" >&2; exit 1; }
echo "openjpeg sources ready"
