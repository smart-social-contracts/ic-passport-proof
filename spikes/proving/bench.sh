#!/usr/bin/env bash
# Time one command N times at a given thread count, inside the sandbox, and append one TSV row per run.
#   bench.sh <tsv> <label> <threads> <runs> <cmd...>
# Threads are limited twice: taskset pins the process to <threads> logical CPUs (distinct physical
# cores first: this laptop is a Ryzen 5 PRO 4650U, 6 cores / 12 threads, siblings are (0,1),(2,3),...),
# and HARDWARE_CONCURRENCY (bb) / OMP_NUM_THREADS (rapidsnark) tell the prover how many threads to start.
# Columns: label threads run wall_s max_rss_kb user_s sys_s load1_before load1_after exit
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
TSV=$1 LABEL=$2 T=$3 RUNS=$4; shift 4
case $T in
  1) CPUS=0 ;;
  2) CPUS=0,2 ;;
  4) CPUS=0,2,4,6 ;;
  6) CPUS=0,2,4,6,8,10 ;;
  8) CPUS=0,2,4,6,8,10,1,3 ;;
  12) CPUS=0-11 ;;
  *) echo "unsupported thread count $T" >&2; exit 2 ;;
esac
B=/home/user/dev/ic-passport-proof-build/prove
mkdir -p "$B/logs/time"
for r in $(seq 1 "$RUNS"); do
  tf="$B/logs/time/${LABEL}.t${T}.r${r}.time"
  lb=$(cut -d' ' -f1 /proc/loadavg)
  bash "$HERE/sandbox.sh" /usr/bin/time -v -o "$tf" \
    taskset -c "$CPUS" env HARDWARE_CONCURRENCY="$T" OMP_NUM_THREADS="$T" RAYON_NUM_THREADS="$T" "$@" \
    > "$B/logs/time/${LABEL}.t${T}.r${r}.out" 2>&1
  ec=$?
  la=$(cut -d' ' -f1 /proc/loadavg)
  wall=$(awk -F': ' '/Elapsed \(wall clock\)/{print $2}' "$tf" | awk -F: '{ if (NF==3) print $1*3600+$2*60+$3; else print $1*60+$2 }')
  rss=$(awk -F': ' '/Maximum resident set size/{print $2}' "$tf")
  usr=$(awk -F': ' '/User time/{print $2}' "$tf")
  sys=$(awk -F': ' '/System time/{print $2}' "$tf")
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$LABEL" "$T" "$r" "$wall" "$rss" "$usr" "$sys" "$lb" "$la" "$ec" | tee -a "$TSV"
done
