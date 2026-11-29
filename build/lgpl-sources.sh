#!/usr/bin/env bash
# Collect the source of the LGPL libraries inside the APK into one archive: the exact source jars (pinned in
# lgpl-sources.lock) and the licence texts. The LGPL asks us to offer the source with the binary, and Maven Central
# alone is not enough: it can change or go away (docs/phase0/app-stack.md, section 3.1).
#   build/lgpl-sources.sh <output.tar.gz>
# The archive is the same bytes every time it is made from the same pins.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(dirname "$HERE")"
LICENCES="$REPO/app/android/src/main/assets/licenses"
OUT="$(realpath -m "${1:?usage: lgpl-sources.sh <output.tar.gz>}")"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
DIR="$WORK/lgpl-sources"
mkdir "$DIR"

while read -r path sha256; do
  # A Maven path is <group as directories>/<artifact>/<version>/<file>.
  version="$(basename "$(dirname "$path")")"
  artifact="$(basename "$(dirname "$(dirname "$path")")")"
  group="$(dirname "$(dirname "$(dirname "$path")")" | tr / .)"
  grep -q "<component group=\"$group\" name=\"$artifact\" version=\"$version\">" "$REPO/app/gradle/verification-metadata.xml" \
    || { echo "lgpl-sources: $group:$artifact:$version is not a dependency of the APK (app/gradle/verification-metadata.xml)" >&2; exit 1; }
  file="$DIR/$(basename "$path")"
  curl -fsSL --retry 3 --retry-delay 5 -o "$file" "https://repo1.maven.org/maven2/$path"
  echo "$sha256  $file" | sha256sum -c - >/dev/null || { echo "lgpl-sources: $path does not match lgpl-sources.lock" >&2; exit 1; }
done < <(grep -v -e '^#' -e '^$' "$HERE/lgpl-sources.lock")

cp "$LICENCES/GPL-3.0.txt" "$LICENCES/LGPL-3.0.txt" "$LICENCES/LGPL-2.1.txt" "$DIR/"
cat > "$DIR/README.txt" <<'TEXT'
Source of the LGPL libraries in the ic-passport-proof APK
=========================================================

These are the source jars of the libraries the APK contains, unmodified, exactly as published on Maven Central. Their
sha256 are pinned in build/lgpl-sources.lock of the source repository, and the APK is built from the binary jars with the
same versions (app/gradle/verification-metadata.xml).

  jmrtd-0.8.10-sources.jar          JMRTD, LGPL-3.0-or-later (GPL-3.0.txt, LGPL-3.0.txt)
  scuba-smartcards-0.1.0-sources.jar, scuba-sc-android-0.1.0-sources.jar
                                    SCUBA, LGPL-3.0-or-later
  cert-cvc-1.4.13-sources.jar       cert-cvc, LGPL-2.1 (LGPL-2.1.txt)

You may replace these libraries and rebuild the app: the whole app is open source and rebuilds bit for bit, see
docs/REBUILDING.md in the source repository.
TEXT

tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode='u=rwX,go=rX' -C "$WORK" -cf - lgpl-sources \
  | gzip -n -9 > "$OUT"
echo "lgpl-sources: $(basename "$OUT"), $(stat -c %s "$OUT") bytes"
