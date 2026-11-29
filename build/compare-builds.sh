#!/usr/bin/env bash
# Compare what two builds of the same commit wrote, byte for byte (R10, R11).
#   build/compare-builds.sh <out-a> <out-b> [report-dir]
# Fails if the two directories do not hold the same files with the same bytes. For every file that differs it runs
# diffoscope and writes the report to report-dir (default: the current directory).
set -uo pipefail
A="${1:?usage: compare-builds.sh <out-a> <out-b> [report-dir]}"
B="${2:?usage: compare-builds.sh <out-a> <out-b> [report-dir]}"
REPORT="${3:-.}"
status=0

files_of() { (cd "$1" && find . -type f -printf '%P\n' | LC_ALL=C sort); }
if [ "$(files_of "$A")" != "$(files_of "$B")" ]; then
  echo "The two builds wrote different files:" >&2
  diff <(files_of "$A") <(files_of "$B") >&2
  status=1
fi

while read -r file; do
  [ -f "$B/$file" ] || continue
  if cmp -s "$A/$file" "$B/$file"; then
    echo "same:      $file  $(sha256sum < "$A/$file" | cut -d' ' -f1)"
  else
    echo "DIFFERENT: $file  $(sha256sum < "$A/$file" | cut -d' ' -f1)  $(sha256sum < "$B/$file" | cut -d' ' -f1)" >&2
    mkdir -p "$REPORT"
    timeout 1800 diffoscope --html "$REPORT/$file.html" --text "$REPORT/$file.txt" "$A/$file" "$B/$file"
    head -n 200 "$REPORT/$file.txt"
    status=1
  fi
done < <(files_of "$A")
exit $status
