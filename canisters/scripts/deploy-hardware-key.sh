#!/usr/bin/env bash
# Deploy the registry with a hardware key (a YubiKey's PIV key, or any PKCS#11 key on P-256) as its ONLY key: the key
# converts its own ICP into cycles, creates the canister as its only controller and makes every change. No other key
# ever controls the canister or holds the money. Run it from the repository root, in a terminal, with the key plugged
# in; it asks for the PIN once and the key blinks whenever it wants a touch (a YubiKey with a cached touch policy needs
# one touch per 15 seconds of signing). Then it runs `check`.
#
#   IPP_HSM_KEY_ID=01 IPP_NETWORK=ic IPP_CSCA_PROPOSAL=<dir of proposal-*.json> IPP_CONVERT_ICP=2.7 \
#   IPP_CYCLES=3500000000000 [IPP_REQUESTERS=<p1,p2>] [IPP_FINAL_CONTROLLER=<expected principal>] \
#   IPP_BUILD=<build folder with wasm/ and home/bin/dfx> canisters/scripts/deploy-hardware-key.sh
#
# The variables are those of scripts/deploy.sh (see its top). It can be run again after an interruption: what is done
# is not done twice (the ICP is converted once; the canister is created once, installed once).
set -euo pipefail
R="$(cd "$(dirname "$0")/../.." && pwd)"
: "${IPP_HSM_KEY_ID:?the key's PKCS#11 id, e.g. 01 for a YubiKey's PIV slot 9a}"
: "${IPP_NETWORK:?ic, or the URL of a local IC}"
[ -S /run/pcscd/pcscd.comm ] || [ "$IPP_HSM_KEY_ID" = plaintext-stand-in ] || { echo "pcscd is not running: no smart card can be reached" >&2; exit 1; }
if [ -z "${DFX_HSM_PIN:-}" ] && [ "$IPP_HSM_KEY_ID" != plaintext-stand-in ]; then
  read -rsp "PIN of the hardware key: " DFX_HSM_PIN < /dev/tty; echo
fi
export DFX_HSM_PIN="${DFX_HSM_PIN:-}" IPP_WITH_PCSCD=1
cd "$R"
canisters/sandbox.sh bash scripts/deploy.sh setup
canisters/sandbox.sh bash scripts/deploy.sh check
