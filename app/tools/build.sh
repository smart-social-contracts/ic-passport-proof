#!/usr/bin/env bash
# Run Gradle the way the reproducible build needs it: no daemon, no caches that skip work.
#   tools/build.sh assembleRelease
set -euo pipefail
cd "$(dirname "$0")/.."
# The SRS goes into the APK as an asset (not committed: 64 MiB). srs.sh checks its sha256 whether it downloads or finds it.
prover-native/srs.sh android/src/main/assets/srs
tools/fetch-tesseract.sh
tools/fetch-openjpeg.sh
exec gradle --no-daemon --no-build-cache --no-configuration-cache --console=plain "$@"
