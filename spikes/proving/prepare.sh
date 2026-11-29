#!/usr/bin/env bash
# Phase-0 proving spike, step 2: compile the circuits, build synthetic inputs, witnesses, first
# proofs and verification keys, and count gates/constraints. Run after setup.sh. Idempotent.
#   bash spikes/proving/prepare.sh
# Everything third-party (nargo, bb, node, rapidsnark) runs inside sandbox.sh, under heavy.sh.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
B=/home/user/dev/ic-passport-proof-build/prove
HEAVY="bash /home/user/dev/smartsocialcontracts/some-repos-3/.cto/heavy.sh"
SB="bash $HERE/sandbox.sh"
Z=$B/src/zkpassport-circuits T=$B/src/zkpassport-circuits/target

ZKP_CIRCUITS="sig_check_dsc_tbs_700_rsa_pkcs_4096_sha256 sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256
  data_check_integrity_sa_sha256_dg_sha256 compare_age disclose_bytes exclusion_check_sanctions outer_count_4
  sig_check_dsc_tbs_700_ecdsa_nist_p256_sha256 sig_check_id_data_tbs_700_ecdsa_nist_p256_sha256"

# 1. compile (nargo 1.0.0, constrained, as the release build does), and the AA circuits
HEAVY_GB=8 $HEAVY $SB bash -c "cd $Z && for c in $(echo $ZKP_CIRCUITS); do
    [ -f target/\$c.json ] || nargo compile --silence-warnings --package \$c; done
  cd $B/work/aa && nargo compile --silence-warnings --workspace"

# 2. gate counts
mkdir -p "$B/logs/gates"
HEAVY_GB=4 $HEAVY $SB bash -c "for f in $T/*.json $B/work/aa/target/*.json; do
    bb gates -t noir-recursive -b \$f > $B/logs/gates/\$(basename \$f .json).json 2>/dev/null; done"

# 3. synthetic inputs, witnesses, first proof + vk per circuit, then the outer circuit's inputs
for profile in rsa ecdsa; do
  I=$B/work/zkp-in/$profile W=$B/work/zkp-wit/$profile P=$B/work/zkp-proofs/$profile
  [ -f "$I/profile.json" ] || $SB bash -c "cd $B/work/zkp-node && ZKP_TARGET=$T ./node_modules/.bin/tsx gen.ts inputs $profile $I"
  list=$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["dsc"], d["id"], d["integrity"], "compare_age", "disclose_bytes")' "$I/profile.json")
  HEAVY_GB=4 $HEAVY $SB bash -c "mkdir -p $W $P; for c in $list; do
      [ -f $W/\$c.gz ] || noir-execute execute -a $T/\$c.json -p $I/\$c.json -o $W -w \$c
      [ -f $P/\$c/vk ] || { mkdir -p $P/\$c; bb prove -t noir-recursive -b $T/\$c.json -w $W/\$c.gz -o $P/\$c --write_vk; }
      bb verify -t noir-recursive -p $P/\$c/proof -i $P/\$c/public_inputs -k $P/\$c/vk; done"
done
I=$B/work/zkp-in/rsa W=$B/work/zkp-wit/rsa P=$B/work/zkp-proofs/rsa
[ -f "$I/outer_count_4.json" ] || $SB bash -c "cd $B/work/zkp-node && ZKP_TARGET=$T ./node_modules/.bin/tsx gen.ts outer $I $P"
HEAVY_GB=8 $HEAVY $SB bash -c "[ -f $W/outer_count_4.gz ] || noir-execute execute -a $T/outer_count_4.json -p $I/outer_count_4.json -o $W -w outer_count_4
  [ -f $P/outer_count_4/vk ] || { mkdir -p $P/outer_count_4; bb prove -t noir-recursive -b $T/outer_count_4.json -w $W/outer_count_4.gz -o $P/outer_count_4 --write_vk; }
  bb verify -t noir-recursive -p $P/outer_count_4/proof -i $P/outer_count_4/public_inputs -k $P/outer_count_4/vk"

# 4. Rarimo: synthetic inputs and wasm witnesses for the published circuits, one proof each, verified
R=$B/work/rarimo/registerIdentity_1_256_3_5_576_248_NA.dev RN=registerIdentity_1_256_3_5_576_248_NA
Q=$B/work/rarimo/queryIdentity.dev RI=$B/work/rarimo-in RO=$B/work/rarimo-out
HEAVY_GB=4 $HEAVY $SB bash -c "mkdir -p $RI $RO
  [ -f $RI/reg-sha2.json ] || node $B/scripts/make-input.js $B/src/rarimo-circuits/test/poseidon.js sha2 $RI/reg-sha2.json
  [ -f $RI/query.json ] || node $B/scripts/make-query-input.js $B/src/rarimo-circuits/test/poseidon.js $RI/query.json
  [ -f $RI/reg-sha2.wtns ] || node $R/${RN}_js/generate_witness.js $R/$RN.wasm $RI/reg-sha2.json $RI/reg-sha2.wtns
  [ -f $RI/query.wtns ] || node $Q/queryIdentity_js/generate_witness.js $Q/queryIdentity.wasm $RI/query.json $RI/query.wtns
  rapidsnark-prover $R/circuit_final.zkey $RI/reg-sha2.wtns $RO/reg-proof.json $RO/reg-public.json
  rapidsnark-verifier $R/verification_key.json $RO/reg-public.json $RO/reg-proof.json
  rapidsnark-prover $Q/circuit_final.zkey $RI/query.wtns $RO/query-proof.json $RO/query-public.json
  rapidsnark-verifier $Q/verification_key.json $RO/query-public.json $RO/query-proof.json"
python3 -I "$HERE/rarimo/circuit-info.py" "$R/circuit_final.zkey"
python3 -I "$HERE/rarimo/circuit-info.py" "$Q/queryIdentity.r1cs"
echo "prepare done"
