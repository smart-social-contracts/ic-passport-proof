#!/usr/bin/env bash
# Reproduce the numbers. Needs: the scratch dir from sandbox.sh (B), a venv in $B/venv (pip install -r requirements.txt inside sandbox.sh),
# and the downloads from fetch.sh in $B/dl. Usage: spikes/coverage/run.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
B=/home/user/dev/ic-passport-proof-build/coverage
mkdir -p "$B/scripts" "$B/out"
cp "$HERE"/{parse_masterlists.py,build_matrix.py,stack_support.py,known_curves.json,sources.json} "$B/scripts/"
"$HERE/sandbox.sh" python3 -I "$B/scripts/parse_masterlists.py" "$B/scripts/sources.json" "$B/dl" "$B/out" "$B/scripts/known_curves.json" >/dev/null
"$HERE/sandbox.sh" python3 -I "$B/scripts/build_matrix.py" "$B/out/coverage-csca.csv" "$B/dl" "$B/out" "$B/repos" >/dev/null
ls -l "$B/out"
