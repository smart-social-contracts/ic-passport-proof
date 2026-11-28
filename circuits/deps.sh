#!/usr/bin/env bash
# Noir dependencies at pinned commits (see deps.lock).
#   circuits/deps.sh fetch     clone every dependency into nargo's cache and check its commit; run before nargo
#   circuits/deps.sh verify    fail if nargo's cache holds anything that deps.lock does not pin; run after nargo
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CACHE="${NARGO_HOME:-$HOME/nargo}"

# One line per pinned dependency: "<cache dir> <commit> <url> <tag>".
# nargo keeps a dependency in <cache>/<host>/<path>/<tag>.
pinned() {
  grep -v -e '^#' -e '^$' "$HERE/deps.lock" | while read -r url tag commit; do
    echo "$CACHE/${url#https://}/$tag $commit $url $tag"
  done
}

check_commit() {
  local got
  got="$(git -C "$1" rev-parse HEAD)"
  [ "$got" = "$2" ] || { echo "deps: $1 is at $got, deps.lock says $2" >&2; exit 1; }
}

fetch() {
  pinned | while read -r dir commit url tag; do
    [ -d "$dir/.git" ] || git -c advice.detachedHead=false clone -q --depth 1 --branch "$tag" "$url" "$dir"
    check_commit "$dir" "$commit"
  done
}

verify() {
  find "$CACHE" -mindepth 4 -maxdepth 4 -type d | while read -r dir; do
    commit="$(pinned | awk -v dir="$dir" '$1 == dir { print $2 }')"
    [ -n "$commit" ] || { echo "deps: $dir is not pinned in deps.lock" >&2; exit 1; }
    check_commit "$dir" "$commit"
  done
}

case "${1:-}" in
  fetch) fetch ;;
  verify) verify ;;
  *) echo "usage: deps.sh fetch|verify" >&2; exit 2 ;;
esac
