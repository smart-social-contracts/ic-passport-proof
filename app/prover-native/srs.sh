#!/usr/bin/env bash
# Make, or check, the SRS the prover needs: the first 2^20 G1 points and the G2 point of Aztec's ceremony CRS,
# in the layout Barretenberg reads (bn254_g1.dat: 64-byte points, bn254_g2.dat: 128 bytes).
#   app/prover-native/srs.sh <dir>
# Files already in <dir> are only checked. Missing ones are downloaded from the ceremony's own host: for G1 only
# the first 64 MiB of its 6.4 GB. Either way the script fails unless both files have the sha256 recorded here.
# 2^20 points are what the largest circuits need: reg_dsc_p384_sha384 has 395,370 gates (2^19, circuits/BENCHMARKS.md),
# and the P-521 and brainpoolP512r1 registration circuits with SHA-512 are bigger than that.
# The SRS goes into the APK, not into git; the host tests also check it against the chunk hashes compiled into
# Barretenberg.
set -euo pipefail
DIR="${1:?usage: srs.sh <dir>}"

G1_URL=https://crs.aztec.network/g1.dat
G1_BYTES=$((1048576 * 64))
G1_SHA256=5d0ff516149e0c6644ab16567b914c9d02bf41f872c1129af8436b41d4d82c62
G2_URL=https://crs.aztec.network/g2.dat
G2_SHA256=01797bfc4de5a96f0e516a9ea4537d18786dc30cb991aca4274c95822b69c32f

mkdir -p "$DIR"
[ -f "$DIR/bn254_g1.dat" ] || curl -fsSL --retry 3 -r "0-$((G1_BYTES - 1))" -o "$DIR/bn254_g1.dat" "$G1_URL"
[ -f "$DIR/bn254_g2.dat" ] || curl -fsSL --retry 3 -o "$DIR/bn254_g2.dat" "$G2_URL"
sha256sum -c - <<SUMS
$G1_SHA256  $DIR/bn254_g1.dat
$G2_SHA256  $DIR/bn254_g2.dat
SUMS
