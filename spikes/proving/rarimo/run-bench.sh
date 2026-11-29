#!/usr/bin/env bash
# Benchmark Rarimo's published Groth16 circuits: wasm witness generation (node, single-threaded) and
# rapidsnark proving at 1, 4 and 8 threads. Run through heavy.sh.
#   run-bench.sh <tsv> [runs]
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
B=/home/user/dev/ic-passport-proof-build/prove
TSV=$1 RUNS=${2:-3}
OUT=$B/work/rarimo-bench-out; mkdir -p "$OUT"
REG=$B/work/rarimo/registerIdentity_1_256_3_5_576_248_NA.dev; RN=registerIdentity_1_256_3_5_576_248_NA
Q=$B/work/rarimo/queryIdentity.dev
bash "$HERE/bench.sh" "$TSV" "rarimo-register-witness-wasm" 1 "$RUNS" \
  node "$REG/${RN}_js/generate_witness.js" "$REG/$RN.wasm" "$B/work/rarimo-in/reg-sha2.json" "$OUT/reg.wtns"
bash "$HERE/bench.sh" "$TSV" "rarimo-query-witness-wasm" 1 "$RUNS" \
  node "$Q/queryIdentity_js/generate_witness.js" "$Q/queryIdentity.wasm" "$B/work/rarimo-in/query.json" "$OUT/query.wtns"
for th in 1 4 8; do
  bash "$HERE/bench.sh" "$TSV" "rarimo-register-prove" "$th" "$RUNS" \
    rapidsnark-prover "$REG/circuit_final.zkey" "$B/work/rarimo-in/reg-sha2.wtns" "$OUT/reg-proof.json" "$OUT/reg-public.json"
  bash "$HERE/bench.sh" "$TSV" "rarimo-query-prove" "$th" "$RUNS" \
    rapidsnark-prover "$Q/circuit_final.zkey" "$B/work/rarimo-in/query.wtns" "$OUT/query-proof.json" "$OUT/query-public.json"
done
