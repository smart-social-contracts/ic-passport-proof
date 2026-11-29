#!/usr/bin/env bash
# Run Gradle the way the reproducible build needs it: no daemon, no caches that skip work.
#   tools/build.sh assembleRelease
set -euo pipefail
cd "$(dirname "$0")/.."
tools/fetch-tesseract.sh
exec gradle --no-daemon --no-build-cache --no-configuration-cache --console=plain "$@"
