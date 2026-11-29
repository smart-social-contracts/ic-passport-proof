#!/usr/bin/env bash
# Check that a release APK is our unsigned build plus a signature, and nothing else (R10).
#   build/compare-release.sh <release.apk> <unsigned-build.apk> [report-dir]
# Uses `apksigcopier compare`: it copies the release's signature onto the unsigned build and has apksigner verify the
# result, so the two must hold the same bytes apart from the signing block. If they differ, diffoscope writes its report
# (diffoscope.html and .txt) to report-dir, default the current directory. Needs apksigner on PATH, which the build container has.
set -uo pipefail
RELEASE="${1:?usage: compare-release.sh <release.apk> <unsigned-build.apk> [report-dir]}"
BUILD="${2:?usage: compare-release.sh <release.apk> <unsigned-build.apk> [report-dir]}"
REPORT="${3:-.}"

if apksigcopier compare "$RELEASE" "$BUILD" --unsigned; then
  echo "SAME: $(basename "$RELEASE") is $(basename "$BUILD") with a signature added."
  exit 0
fi
echo "DIFFERENT: $(basename "$RELEASE") is not $(basename "$BUILD") plus a signature. Running diffoscope." >&2
# The release carries a signing block that the build does not have, so that shows up in the report too; the rest is the news.
# diffoscope exits 1 when it finds differences, which is what we expect.
mkdir -p "$REPORT"
timeout 1800 diffoscope --html "$REPORT/diffoscope.html" --text "$REPORT/diffoscope.txt" "$RELEASE" "$BUILD"
head -n 200 "$REPORT/diffoscope.txt"
echo "The full report is $REPORT/diffoscope.html" >&2
exit 1
