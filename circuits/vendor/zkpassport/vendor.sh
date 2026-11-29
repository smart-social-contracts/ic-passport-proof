#!/usr/bin/env bash
# Rebuild this directory from zkpassport/circuits at the pinned commit plus changes.patch.
#   circuits/vendor/zkpassport/vendor.sh <checkout of https://github.com/zkpassport/circuits>
# Afterwards `git status` is clean if and only if the vendored code is exactly "upstream + changes.patch".
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
COMMIT=2e0bcec3a835921d137a6d5c5256f33ffc29ac14
# Paths under src/noir/lib of the upstream repository
LIBS="utils commitment/common commitment/dsc-to-id sig-check/common sig-check/rsa sig-check/ecdsa data-check/tbs-pubkey data-check/integrity"

UPSTREAM="${1:?usage: vendor.sh <checkout of zkpassport/circuits>}"
[ "$(git -C "$UPSTREAM" rev-parse HEAD)" = "$COMMIT" ] || { echo "the checkout is not at $COMMIT" >&2; exit 1; }

rm -rf "$HERE/lib"
for lib in $LIBS; do
  mkdir -p "$HERE/lib/$lib"
  cp -r "$UPSTREAM/src/noir/lib/$lib/." "$HERE/lib/$lib/"
done
cp "$UPSTREAM/LICENSE" "$HERE/LICENSE"
patch --quiet --directory "$HERE" --strip 1 --remove-empty-files --no-backup-if-mismatch < "$HERE/changes.patch"
