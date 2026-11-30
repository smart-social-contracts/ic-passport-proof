#!/usr/bin/env bash
# A local IC for the app (after fetch-tools.sh and build.sh): PocketIC 16.1.0 in live mode with its HTTP gateway and
# the registry canister in TEST MODE, set up:
#   - set_vk for every key in $IPP_VK_DIR (default circuits/fixtures/vk);
#   - the trust anchors of $IPP_CSCA_PROPOSAL applied: by default the synthetic ones of
#     circuits/fixtures/csca_proposal.json; a directory applies all of tools/csca-update's parts (proposal-*.json)
#     in name order, e.g. the real CSCAs for a test with a real passport.
#   - the requesters in $IPP_REQUESTERS (principals, separated by commas or spaces) are allowed to create requests.
#     The registry takes requests from nobody else, so with none set it cannot be asked anything until its controller
#     calls add_requester.
#   - the files the canister serves to the app, if $IPP_FILES_DIR names a folder with them (each named by its id: the
#     circuits that circuits/scripts/build-app-assets writes, bn254_g1.dat and bn254_g2.dat of app/prover-native/srs.sh;
#     under $IPP_BUILD, so that the sandbox sees it). The app downloads its circuits from the registry of the request,
#     so without them a phone cannot prove against this local IC. As in deploy.sh, a file that is not the one the
#     canister's manifest names stops the script.
# Prints (and writes to $IPP_BUILD/deploy-local/canisters.json) the gateway URL, the canister id, the controller
# and the instance's root key, then keeps running until Ctrl-C.
#
# No user identity is used: the controller is a throwaway Ed25519 key made here, in $IPP_BUILD/deploy-local.
# Options: IPP_LOCAL_PORT (gateway port, default: any free one; required in the sandbox), IPP_LOCAL_BIND (default
# 127.0.0.1; an Android emulator reaches the host's 127.0.0.1 as 10.0.2.2, a phone on the LAN needs e.g. 0.0.0.0),
# IPP_LOCAL_FOREVER=1 (keep running when stdin closes).
# Locally run it through canisters/sandbox.sh. The sandbox has a network of its own, so it opens the gateway port on this
# machine (on IPP_LOCAL_BIND) for IPP_LOCAL_PORT only, and that port must be known before it starts.
# For a network (or a local IC that is already running) see scripts/deploy.sh.
set -euo pipefail
S="$(cd "$(dirname "$0")/.." && pwd)"
R="$(cd "$S/.." && pwd)"
B="${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/canister}"
[ "${CI_SANDBOX:-}" != 1 ] || [ -n "${IPP_LOCAL_PORT:-}" ] || { echo "deploy-local.sh: in the sandbox, set IPP_LOCAL_PORT" >&2; exit 1; }
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$B/target}"
D="$B/deploy-local"
mkdir -p "$D"
if [ ! -f "$D/identity.pem" ]; then
  openssl genpkey -algorithm ed25519 -out "$D/identity.pem"
  chmod 600 "$D/identity.pem"
fi
openssl pkey -in "$D/identity.pem" -pubout -outform DER -out "$D/identity.der"

export POCKET_IC_BIN="$B/home/bin/pocket-ic"
cd "$S"
cargo build -q --locked -p ipp_pocketic_tests --bin deploy_local
exec "$CARGO_TARGET_DIR/debug/deploy_local" \
  "$B/wasm/ipp_registry.wasm" \
  "${IPP_VK_DIR:-$R/circuits/fixtures/vk}" \
  "${IPP_CSCA_PROPOSAL:-$R/circuits/fixtures/csca_proposal.json}" \
  "$D/identity.der" \
  "$D/canisters.json" \
  "${IPP_REQUESTERS:-}"
