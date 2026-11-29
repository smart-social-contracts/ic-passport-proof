#!/usr/bin/env bash
# Fetch the C++ sources pinned in sources.lock into a directory and check them. Idempotent.
#   app/prover-native/fetch-sources.sh <dir>
# The result is what build.rs reads through IPP_NATIVE_SOURCES. Nothing fetched here is run.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="${1:?usage: fetch-sources.sh <dir>}"
mkdir -p "$DEST"

# One hash for a checkout: the sha256 of the sorted `sha256sum` lines of every file outside .git.
tree_sha256() {
  (cd "$1" && find . -path ./.git -prune -o -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)
}

grep -v -e '^#' -e '^$' "$HERE/sources.lock" | while read -r name url commit sha256 directories; do
  dir="$DEST/$name"
  if [ ! -d "$dir/.git" ]; then
    git init -q "$dir"
    git -C "$dir" remote add origin "$url"
    git -C "$dir" sparse-checkout init --cone
    # shellcheck disable=SC2086  # the directories are separate arguments
    git -C "$dir" sparse-checkout set $directories
    git -C "$dir" fetch -q --depth 1 --filter=blob:none origin "$commit"
    git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD
  fi
  got="$(git -C "$dir" rev-parse HEAD)"
  [ "$got" = "$commit" ] || { echo "sources: $name is at $got, sources.lock says $commit" >&2; exit 1; }
  got="$(tree_sha256 "$dir")"
  [ "$got" = "$sha256" ] || { echo "sources: $name hashes to $got, sources.lock says $sha256" >&2; exit 1; }
  echo "sources: $name $commit ok"
done
