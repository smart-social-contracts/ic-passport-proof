#!/usr/bin/env bash
# Measure proving time and peak RAM on an attached Android arm64 phone (adb, USB debugging on).
#   bash spikes/proving/phone/run-on-phone.sh
# Env: THREADS="1 4 8" RUNS=3 COOL=20 (seconds between runs) OUTER=0|1 (also the 2^22 outer
#      aggregation circuit: pushes a 269 MB request and needs ~4 GB RAM) ADB=<path to adb>
# If the artefacts are missing it runs setup.sh, prepare.sh and phone/build.sh first (~1.6 GB of
# downloads and builds in /home/user/dev/ic-passport-proof-build/prove, roughly 15-30 min).
# Results: spikes/proving/phone/results/<model>-<date>.txt, and every proof is pulled back and
# verified on the host (bb verify / rapidsnark verifier).
# Measured on the phone: proving only (bb UltraHonk via bbapi_bench, rapidsnark Groth16). Witnesses
# are generated on the host: witness generation on the phone is not covered (see RESULTS.md).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
B=/home/user/dev/ic-passport-proof-build/prove
A=$B/phone-artefacts
ADB_BIN=${ADB:-/home/user/dev/zkpassport-build/tools/android-sdk/platform-tools/adb}
THREADS=${THREADS:-1 4 8} RUNS=${RUNS:-3} COOL=${COOL:-20} OUTER=${OUTER:-0}
D=/data/local/tmp/zkbench
SB="bash $HERE/../sandbox.sh"
# adb is a downloaded binary too: it runs in the sandbox, with /dev/bus/usb bound (SANDBOX_USB=1).
# Its key lives in the build dir, so the phone asks once to allow USB debugging for it.
adb_() { SANDBOX_USB=1 bash "$HERE/../sandbox.sh" "$ADB_BIN" "$@"; }

need=(bbapi_bench timerss prover zkp-sub.req reg.zkey reg.wtns query.zkey query.wtns)
[ "$OUTER" = 1 ] && need+=(zkp-outer.req)
for f in "${need[@]}"; do
  if [ ! -e "$A/$f" ]; then
    echo "artefact $f missing: running setup, prepare and phone build"
    bash "$HERE/../setup.sh" && bash "$HERE/../prepare.sh" && OUTER=$OUTER bash "$HERE/build.sh"
    break
  fi
done

[ "$(adb_ get-state 2>/dev/null | tr -d '\r')" = device ] || { echo "no phone: adb devices shows none (enable USB debugging and allow this computer)" >&2; adb_ devices >&2; exit 1; }
sh() { adb_ shell "$@" | tr -d '\r'; }
model=$(sh getprop ro.product.model | tr ' /' '__')
mkdir -p "$HERE/results"
OUT=$HERE/results/$model-$(date +%Y%m%d-%H%M).txt
{
  echo "# $(date -Is) $(sh getprop ro.product.manufacturer) $(sh getprop ro.product.model), Android $(sh getprop ro.build.version.release), SoC $(sh getprop ro.soc.manufacturer) $(sh getprop ro.soc.model)"
  sh grep -E 'MemTotal|MemAvailable' /proc/meminfo
  for c in $(sh ls /sys/devices/system/cpu | grep -E '^cpu[0-9]+$'); do
    echo "$c max_khz $(sh cat /sys/devices/system/cpu/$c/cpufreq/cpuinfo_max_freq 2>/dev/null || echo ?)"; done
} | tee "$OUT"

# CPUs sorted by max frequency, fastest first; T threads are pinned to the T fastest
mapfile -t fast < <(for c in $(sh ls /sys/devices/system/cpu | grep -E '^cpu[0-9]+$'); do
  echo "$(sh cat /sys/devices/system/cpu/$c/cpufreq/cpuinfo_max_freq 2>/dev/null || echo 0) ${c#cpu}"; done | sort -k1,1nr -k2,2nr | awk '{print $2}')
mask() { local m=0 i; for i in "${fast[@]:0:$1}"; do m=$((m | (1 << i))); done; printf '%x' "$m"; }
temp() { sh 'cat /sys/class/thermal/thermal_zone*/temp 2>/dev/null' | sort -n | tail -1; }

sh mkdir -p $D
for f in "${need[@]}"; do
  src=$(readlink -f "$A/$f")
  if [ "$(sh "stat -c %s $D/$f 2>/dev/null || echo 0")" != "$(stat -c %s "$src")" ]; then adb_ push "$src" "$D/$f" >/dev/null; fi
done
sh chmod 755 $D/bbapi_bench $D/timerss $D/prover

run() { # label threads cmd...
  local label=$1 t=$2; shift 2
  sleep "$COOL"
  echo "## $label threads=$t mask=$(mask "$t") max_temp_mC_before=$(temp) $(sh cat /proc/loadavg)" | tee -a "$OUT"
  sh "cd $D && HARDWARE_CONCURRENCY=$t OMP_NUM_THREADS=$t taskset $(mask "$t") ./timerss $* 2>&1" | tee -a "$OUT"
}
for t in $THREADS; do
  for r in $(seq 1 "$RUNS"); do
    # request 0 = SRS (2^18 points); 1 = CSCA->DSC RSA-4096, 2 = DSC->SOD RSA-2048, 3 = integrity, 4 = compare_age, 5 = disclose_bytes
    run "zkpassport-subcircuits r$r" "$t" ./bbapi_bench zkp-sub.req resp-sub.bin
    run "rarimo-registerIdentity r$r" "$t" ./prover reg.zkey reg.wtns reg-proof.json reg-public.json
    run "rarimo-queryIdentity r$r" "$t" ./prover query.zkey query.wtns query-proof.json query-public.json
    [ "$OUTER" = 1 ] && run "zkpassport-outer_count_4 r$r" "$t" ./bbapi_bench zkp-outer.req resp-outer.bin
  done
done

# pull the last proofs and verify them on the host
V=$B/work/phone/from-phone; rm -rf "$V"; mkdir -p "$V"
for f in resp-sub.bin reg-proof.json reg-public.json query-proof.json query-public.json; do adb_ pull "$D/$f" "$V/$f" >/dev/null; done
python3 -I "$HERE/bbreq.py" decode "$V/resp-sub.bin" "$V/sub" | tee -a "$OUT"
P=$B/work/zkp-proofs/rsa i=1
for c in sig_check_dsc_tbs_700_rsa_pkcs_4096_sha256 sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256 \
         data_check_integrity_sa_sha256_dg_sha256 compare_age disclose_bytes; do
  echo "verify $c: $($SB bb verify -t noir-recursive -p "$V/sub/$i/proof" -i "$V/sub/$i/public_inputs" -k "$P/$c/vk" 2>&1 | tail -1)" | tee -a "$OUT"
  i=$((i + 1)); done
if [ "$OUTER" = 1 ]; then
  adb_ pull "$D/resp-outer.bin" "$V/resp-outer.bin" >/dev/null
  python3 -I "$HERE/bbreq.py" decode "$V/resp-outer.bin" "$V/outer" | tee -a "$OUT"
  echo "verify outer_count_4: $($SB bb verify -t noir-recursive -p "$V/outer/1/proof" -i "$V/outer/1/public_inputs" -k "$P/outer_count_4/vk" 2>&1 | tail -1)" | tee -a "$OUT"
fi
echo "verify registerIdentity: $($SB rapidsnark-verifier "$B/work/rarimo/registerIdentity_1_256_3_5_576_248_NA.dev/verification_key.json" "$V/reg-public.json" "$V/reg-proof.json" 2>&1 | tail -1)" | tee -a "$OUT"
echo "verify queryIdentity: $($SB rapidsnark-verifier "$B/work/rarimo/queryIdentity.dev/verification_key.json" "$V/query-public.json" "$V/query-proof.json" 2>&1 | tail -1)" | tee -a "$OUT"
echo "results: $OUT"
