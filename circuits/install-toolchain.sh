#!/usr/bin/env bash
# Download nargo and bb as pinned in TOOLCHAIN, check their sha256 and unpack them into a directory.
#   circuits/install-toolchain.sh <dir>
# The archives are third-party code: on a developer machine run this inside circuits/sandbox.sh, with
# <dir> = $B/home/bin (the sandbox has it on PATH).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/TOOLCHAIN"
DEST="${1:?usage: install-toolchain.sh <dir>}"
STAMP="$DEST/.toolchain"
WANT="nargo $NARGO_SHA256 bb $BB_SHA256"

if [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$WANT" ]; then
  echo "toolchain already installed in $DEST"
  exit 0
fi

mkdir -p "$DEST"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# install <binary> <url> <sha256>: the archive is checked before anything is unpacked from it.
install() {
  curl -fsSL --retry 3 -o "$TMP/$1.tar.gz" "$2"
  echo "$3  $TMP/$1.tar.gz" | sha256sum -c - >/dev/null
  tar -xzf "$TMP/$1.tar.gz" -C "$TMP" --no-same-owner
  mv "$TMP/$1" "$DEST/$1"
}

install nargo "$NARGO_URL" "$NARGO_SHA256"
install bb "$BB_URL" "$BB_SHA256"
echo "$WANT" > "$STAMP"
echo "installed nargo $NARGO_VERSION and bb $BB_VERSION in $DEST"
