#!/usr/bin/env bash
# Benchmark witness generation (noir-execute) and proving (bb prove, UltraHonk) for one profile.
#   run-bench.sh <profile: rsa|ecdsa> <tsv> [runs] [circuit...]
# Expects: circuits compiled into $B/src/zkpassport-circuits/target, inputs in $B/work/zkp-in/<profile>,
# witnesses in $B/work/zkp-wit/<profile>, a first proof + vk in $B/work/zkp-proofs/<profile>/<circuit>.
# Run it through heavy.sh. Thread counts: 1, 4, 8; bb also in --slow_low_memory mode at 4 threads.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
B=/home/user/dev/ic-passport-proof-build/prove
PROFILE=$1 TSV=$2 RUNS=${3:-3}; shift 3 || shift $#
T=$B/src/zkpassport-circuits/target
I=$B/work/zkp-in/$PROFILE W=$B/work/zkp-wit/$PROFILE P=$B/work/zkp-proofs/$PROFILE
OUT=$B/work/zkp-bench-out
mkdir -p "$OUT"
if [ $# -gt 0 ]; then CIRCUITS=("$@"); else
  CIRCUITS=($(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["dsc"], d["id"], d["integrity"], "compare_age", "disclose_bytes")' "$I/profile.json"))
fi
for c in "${CIRCUITS[@]}"; do
  # witness generation: ACVM is single-threaded, so one thread count
  bash "$HERE/bench.sh" "$TSV" "zkp-$PROFILE-$c-witness" 1 "$RUNS" \
    noir-execute execute -a "$T/$c.json" -p "$I/$c.json" -o "$OUT" -w "$c"
  for th in 1 4 8; do
    bash "$HERE/bench.sh" "$TSV" "zkp-$PROFILE-$c-prove" "$th" "$RUNS" \
      bb prove -t noir-recursive -b "$T/$c.json" -w "$W/$c.gz" -k "$P/$c/vk" -o "$OUT"
  done
  bash "$HERE/bench.sh" "$TSV" "zkp-$PROFILE-$c-prove-lowmem" 4 "$RUNS" \
    bb prove -t noir-recursive --slow_low_memory -b "$T/$c.json" -w "$W/$c.gz" -k "$P/$c/vk" -o "$OUT"
done
