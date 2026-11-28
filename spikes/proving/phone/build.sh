#!/usr/bin/env bash
# Phase-0 proving spike, phone step 1: build the Android arm64 benchmark binaries and inputs.
# Run after setup.sh and prepare.sh. Output: $B/phone-artefacts (about 0.9 GB with OUTER=1, mostly
# Rarimo's zkey and the outer circuit's SRS).
#   bash spikes/proving/phone/build.sh            # OUTER=1 also builds the 2^22 outer-circuit request
#
# - bbapi_bench: our driver (bbapi_bench.cpp) linked with zig 0.15.1 against bb 6.0.0's
#   libbb-external.a (barretenberg-static-arm64-android). That archive is built with zig's clang
#   20.1.2 and zig's libc++, so the NDK r27 clang (LLVM 18 libc++) cannot link it. The result is a
#   static-pie executable against the NDK's bionic libc.a.
# - timerss: wall time + peak RSS wrapper, NDK clang.
# - prover: rapidsnark v0.0.8 Android build from iden3's release (prebuilt; R12 wants it built from
#   source in the product, this is only a measurement).
# - *.req: msgpack bbapi requests (SRS + circuit + witness + vk) built by bbreq.py; checked on the
#   host with `bb msgpack run` + `bb verify` before they go to the phone.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
B=/home/user/dev/ic-passport-proof-build/prove
SB="bash $HERE/../sandbox.sh"
HEAVY="bash /home/user/dev/smartsocialcontracts/some-repos-3/.cto/heavy.sh"
NDK=/home/user/dev/zkpassport-build/tools/android-sdk/ndk/27.1.12297006/toolchains/llvm/prebuilt/linux-x86_64
NS=$NDK/sysroot
PH=$B/work/phone A=$B/phone-artefacts
mkdir -p "$PH/android-crt" "$A"
cp "$HERE"/bbapi_bench.cpp "$HERE"/timerss.c "$B/scripts/"

# zig needs a libc description; static linking wants crtbegin_static.o (API dir) and libc.a (parent)
for f in crtbegin_static.o crtbegin_dynamic.o crtend_android.o crtbegin_so.o crtend_so.o; do
  ln -sf "$NS/usr/lib/aarch64-linux-android/29/$f" "$PH/android-crt/$f"; done
for f in libc.a libm.a libdl.a; do ln -sf "$NS/usr/lib/aarch64-linux-android/$f" "$PH/android-crt/$f"; done
cat > "$PH/android-libc.txt" <<EOF
include_dir=$NS/usr/include
sys_include_dir=$NS/usr/include/aarch64-linux-android
crt_dir=$PH/android-crt
msvc_lib_dir=
kernel32_lib_dir=
gcc_dir=
EOF
HEAVY_GB=2 $HEAVY $SB bash -c "cd $PH &&
  ZIG_LIBC=$PH/android-libc.txt $B/tools/zig-x86_64-linux-0.15.1/zig c++ -target aarch64-linux-android -O2 -std=c++20 -fPIE \
    $B/scripts/bbapi_bench.cpp $B/tools/android-bb/libbb-external.a -o bbapi_bench &&
  $NDK/bin/llvm-strip bbapi_bench -o $A/bbapi_bench &&
  $NDK/bin/aarch64-linux-android29-clang -O2 -o $A/timerss $B/scripts/timerss.c"
cp "$B/tools/android-rapidsnark/rapidsnark-android-arm64-v0.0.8/bin/prover" "$A/prover"

# bbapi requests: five subcircuits share one 2^18-point SRS; the outer circuit needs 2^22 points
T=$B/src/zkpassport-circuits/target W=$B/work/zkp-wit/rsa P=$B/work/zkp-proofs/rsa
args=()
for c in sig_check_dsc_tbs_700_rsa_pkcs_4096_sha256 sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256 \
         data_check_integrity_sa_sha256_dg_sha256 compare_age disclose_bytes; do
  args+=("$T/$c.json" "$W/$c.gz" "$P/$c/vk" poseidon2); done
G1=$B/home/.bb-crs/bn254_g1.dat
python3 -I "$HERE/bbreq.py" build "$A/zkp-sub.req" "$G1" "$B/dl/crs/g2.dat" 262144 "${args[@]}"
if [ "${OUTER:-0}" = 1 ]; then
  python3 -I "$HERE/bbreq.py" build "$A/zkp-outer.req" "$G1" "$B/dl/crs/g2.dat" 4194304 \
    "$T/outer_count_4.json" "$W/outer_count_4.gz" "$P/outer_count_4/vk" poseidon2
fi

# check the requests on the host: same bbapi code, x86 build
check() { # req
  local name; name=$(basename "$1" .req)
  HEAVY_GB=6 $HEAVY $SB bash -c "bb msgpack run -i $1 > $PH/$name.host-resp"
  rm -rf "$PH/$name.host-dec"; python3 -I "$HERE/bbreq.py" decode "$PH/$name.host-resp" "$PH/$name.host-dec"
}
check "$A/zkp-sub.req"
i=1
for c in sig_check_dsc_tbs_700_rsa_pkcs_4096_sha256 sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256 \
         data_check_integrity_sa_sha256_dg_sha256 compare_age disclose_bytes; do
  $SB bb verify -t noir-recursive -p "$PH/zkp-sub.host-dec/$i/proof" -i "$PH/zkp-sub.host-dec/$i/public_inputs" -k "$P/$c/vk"
  i=$((i + 1)); done
if [ "${OUTER:-0}" = 1 ]; then
  check "$A/zkp-outer.req"
  $SB bb verify -t noir-recursive -p "$PH/zkp-outer.host-dec/1/proof" -i "$PH/zkp-outer.host-dec/1/public_inputs" -k "$P/outer_count_4/vk"
fi

# Rarimo: published zkeys and host-generated witnesses (witness generation is not run on the phone)
ln -sf "$B/work/rarimo/registerIdentity_1_256_3_5_576_248_NA.dev/circuit_final.zkey" "$A/reg.zkey"
ln -sf "$B/work/rarimo-in/reg-sha2.wtns" "$A/reg.wtns"
ln -sf "$B/work/rarimo/queryIdentity.dev/circuit_final.zkey" "$A/query.zkey"
ln -sf "$B/work/rarimo-in/query.wtns" "$A/query.wtns"
ls -laL "$A"
