#!/usr/bin/env bash
# Deploy the registry canister to a network (a local IC or the IC), for a FINAL controller whose key signs as
# little as possible (a hardware key, a multisig):
#
#   deploy.sh setup   The canister is created with two controllers: the final controller, given as a principal, and
#                     a SETUP identity made here for this deployment only. The setup identity installs the wasm,
#                     loads every verification key, applies the trust-anchor proposals, sets the requester
#                     allowlist and reads everything back. Then the one command is printed that the final
#                     controller runs to remove the setup identity: its only signature.
#   deploy.sh check   After that command: the final controller is the only controller, and the canister is still
#                     what was set up (also: its trust-anchor root and the length of its change log are the ones
#                     `setup` saw last). Then the deployment folder, with the setup identity's key, can be deleted.
#
# `setup` can be run again after an interruption: it finds the canister it created and does only what is missing.
# It never reinstalls or upgrades, and it stops at the first thing that is not as expected.
#
#   IPP_NETWORK            the network: `ic`, or the URL of a local IC's gateway (http://127.0.0.1:<port>)
#   IPP_FINAL_CONTROLLER   the principal that controls the canister in the end
#   IPP_CSCA_PROPOSAL      the trust anchors: a proposal file, or a directory of tools/csca-update's parts
#                          (proposal-*.json), applied in name order
#   IPP_REQUESTERS         the principals (separated by commas or spaces) that may create requests; none: a closed
#                          registry, which takes requests from nobody until a controller calls add_requester
#   IPP_DEPLOY_DIR         this deployment's folder: the setup identity, the canister id (default
#                          $IPP_BUILD/deploy/<network>). Keep it until `check` has passed
#   IPP_WASM               default $IPP_BUILD/wasm/ipp_registry.wasm (scripts/build.sh). A plain .wasm only
#   IPP_VK_DIR             default circuits/fixtures/vk: every <circuit_id>.vk in it is loaded
#   IPP_TEST_MODE          1 installs a TEST-MODE registry (synthetic trust anchors, results marked "test"); default 0
#   IPP_CANISTER_ID        use this canister instead of creating one: it must be empty and controlled by exactly the
#                          final controller and the setup identity (run `setup` once to learn its principal)
#   IPP_CYCLES             cycles for the canister created on the IC, paid by the setup identity
#   IPP_EXPECT_CSCA_ROOT   the csca_root (hex) the trust anchors must give, if it is known from elsewhere
#
# dfx does the calls (0.31.0: `IPP_WITH_DFX=1 scripts/fetch-tools.sh` fetches it, checksummed). It runs with its own
# configuration inside IPP_DEPLOY_DIR, so it never reads or writes the identities of the user who runs this script.
# Locally run it through canisters/sandbox.sh. Needs jq.
set -euo pipefail
S="$(cd "$(dirname "$0")/.." && pwd)"
R="$(cd "$S/.." && pwd)"
B="${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/canister}"

die() { echo "deploy.sh: $*" >&2; exit 1; }
step() { echo "== $*"; }

COMMAND="${1:-}"
[ "$COMMAND" = setup ] || [ "$COMMAND" = check ] || die "usage: deploy.sh setup | check (the variables are at the top of the script)"
NET="${IPP_NETWORK:-}"
FINAL="${IPP_FINAL_CONTROLLER:-}"
[ -n "$NET" ] || die "IPP_NETWORK is not set: ic, or the URL of a local IC's gateway"
[ -n "$FINAL" ] || die "IPP_FINAL_CONTROLLER is not set: the principal that controls the canister in the end"
[ "$FINAL" != 2vxsx-fae ] || die "IPP_FINAL_CONTROLLER is the anonymous principal: anyone could then control the canister"
D="${IPP_DEPLOY_DIR:-$B/deploy/$(printf %s "$NET" | tr -c 'A-Za-z0-9.-' _)}"
WASM="${IPP_WASM:-$B/wasm/ipp_registry.wasm}"
VK_DIR="${IPP_VK_DIR:-$R/circuits/fixtures/vk}"
PROPOSAL="${IPP_CSCA_PROPOSAL:-}"
TEST_MODE=false
ENVIRONMENT=production
if [ "${IPP_TEST_MODE:-0}" = 1 ]; then TEST_MODE=true; ENVIRONMENT=test; fi
read -r -a REQUESTERS <<< "$(printf %s "${IPP_REQUESTERS:-}" | tr ',' ' ')"
command -v dfx >/dev/null || die "dfx is not on PATH (IPP_WITH_DFX=1 scripts/fetch-tools.sh fetches it)"
command -v jq >/dev/null || die "jq is not on PATH"

# dfx with a configuration of its own: identities, networks and cache live in the deployment folder, and its usage
# telemetry is off (it is the one thing dfx would otherwise still write under the user's home, in ~/.cache/dfx).
mkdir -p "$D/dfx/.config/dfx" "$D/project" "$D/args"
chmod 700 "$D"
export DFX_CONFIG_ROOT="$D/dfx" DFX_CACHE_ROOT="$D/dfx"
[ -f "$D/dfx/.config/dfx/config.json" ] || echo '{"telemetry":"off"}' > "$D/dfx/.config/dfx/config.json"
# The setup identity is a plain key file on purpose: it exists for one deployment and is removed at the end.
export DFX_WARNING=-mainnet_plaintext_identity
SETUP_NAME=ipp-setup
# dfx wants a project folder to run in; this one only names the canister.
[ -f "$D/project/dfx.json" ] || echo '{"canisters":{"registry":{"type":"custom","candid":"registry.did","wasm":"registry.wasm"}}}' > "$D/project/dfx.json"
cd "$D/project"

dfx_q() { dfx "$@" 2>"$D/dfx.err" || { cat "$D/dfx.err" >&2; die "dfx $1 $2 failed"; }; }
setup_principal() { dfx_q identity get-principal --identity "$SETUP_NAME"; }
# call <method> <candid argument file> : an update call by the setup identity; prints the reply as JSON
call() { dfx_q canister call --network "$NET" --identity "$SETUP_NAME" --update --output json --argument-file "$2" "$CANISTER" "$1"; }
# read_back <method> : a call without arguments. It is sent as an update, so that the answer is certified.
read_back() { echo '()' > "$D/args/empty"; call "$1" "$D/args/empty"; }
sha256_of() { sha256sum "$1" | cut -d' ' -f1; }
# The hex of a blob in dfx's JSON output (a list of bytes); nothing for no input.
hex_of() { jq -r 'map(. as $b | "0123456789abcdef" | .[($b / 16 | floor):($b / 16 | floor) + 1] + .[($b % 16):($b % 16) + 1]) | join("")'; }
blob_literal() { od -An -v -tx1 "$1" | tr -d ' \n' | sed 's/../\\&/g'; }
controllers() { dfx_q canister info --network "$NET" "$CANISTER" | sed -n 's/^Controllers: //p' | tr ' ' '\n' | sort | tr '\n' ' ' | sed 's/ $//'; }
module_hash() { dfx_q canister info --network "$NET" "$CANISTER" | sed -n 's/^Module hash: \(0x\)\{0,1\}//p'; }
sorted() { printf '%s\n' "$@" | sed '/^$/d' | sort | tr '\n' ' ' | sed 's/ $//'; }
# The change log, which a new deployment fills with far fewer entries than one page holds.
change_log() { echo '(0 : nat64, 1000 : nat32)' > "$D/args/log"; call change_log "$D/args/log"; }

FAILED=0
check() { if [ "$2" = "$3" ]; then echo "  ok   $1: $2"; else echo "  FAIL $1: is '$2', expected '$3'"; FAILED=1; fi; }
# What the installed code says it is: the module that was built, a build that verifies proofs, in the wanted mode.
check_build() {
  local status version
  status="$(read_back status)"
  check "module hash" "$(module_hash)" "$WASM_SHA"
  version="$(jq -r .version <<< "$status")"
  case "$version" in
    *mock*) echo "  FAIL version: $version is the test double that verifies no proof"; FAILED=1 ;;
    *) echo "  ok   version: $version" ;;
  esac
  check "environment" "$(jq -r .environment <<< "$status")" "$ENVIRONMENT"
  check "proofs are verified by" "$(jq -r .verifier <<< "$status")" "$CANISTER"
}

# ---- what is to be installed ----------------------------------------------------------------------------------------
[ -f "$WASM" ] || die "$WASM not found: run scripts/build.sh"
# Only a plain module is taken: its hash is what the IC reports, and the mark of the test double can be looked for.
[ "$(head -c 4 "$WASM" | od -An -tx1 | tr -d ' \n')" = 0061736d ] || die "$WASM is not a plain wasm module (a compressed one is not taken: it could not be checked here)"
if grep -a -q 'mock-verifier' "$WASM"; then
  die "$WASM is the test double that verifies no proof; deploy ipp_registry.wasm"
fi
WASM_SHA="$(sha256_of "$WASM")"
shopt -s nullglob
KEYS=("$VK_DIR"/*.vk)
[ "${#KEYS[@]}" -gt 0 ] || die "no verification keys (*.vk) in $VK_DIR"
if [ -d "$PROPOSAL" ]; then PROPOSALS=("$PROPOSAL"/proposal-*.json); else PROPOSALS=("$PROPOSAL"); fi
[ "${#PROPOSALS[@]}" -gt 0 ] && [ -f "${PROPOSALS[0]}" ] || die "IPP_CSCA_PROPOSAL: no proposal file, and no proposal-*.json in a directory"
shopt -u nullglob

if [ ! -f "$D/canister_id" ] && [ "$COMMAND" = check ]; then die "$D has no canister_id: nothing was set up from this folder"; fi

# ---- the setup identity and the canister ----------------------------------------------------------------------------
if ! dfx identity list 2>/dev/null | grep -qx "$SETUP_NAME"; then
  [ "$COMMAND" = setup ] || die "the setup identity is gone from $D"
  dfx_q identity new "$SETUP_NAME" --storage-mode plaintext >/dev/null
fi
SETUP="$(setup_principal)"
[ "$SETUP" != "$FINAL" ] || die "the final controller must not be the setup identity"

if [ -f "$D/canister_id" ]; then
  CANISTER="$(cat "$D/canister_id")"
elif [ -n "${IPP_CANISTER_ID:-}" ]; then
  CANISTER="$IPP_CANISTER_ID"
else
  step "creating the canister, controlled by $FINAL (final) and $SETUP (setup)"
  dfx_q canister create registry --network "$NET" --identity "$SETUP_NAME" --no-wallet \
    --controller "$FINAL" --controller "$SETUP" ${IPP_CYCLES:+--with-cycles "$IPP_CYCLES"} >/dev/null
  CANISTER="$(dfx_q canister id registry --network "$NET")"
fi
echo "$CANISTER" > "$D/canister_id"
echo "canister $CANISTER on $NET; deployment folder $D"

if [ "$COMMAND" = setup ]; then
  [ "$(controllers)" = "$(sorted "$FINAL" "$SETUP")" ] || die "the controllers of $CANISTER are '$(controllers)', not exactly the final controller and the setup identity $SETUP"

  # ---- the wasm ---------------------------------------------------------------------------------------------------
  INSTALLED="$(module_hash)"
  if [ "$INSTALLED" = None ] || [ -z "$INSTALLED" ]; then
    step "installing $(basename "$WASM") (sha256 $WASM_SHA), test_mode = $TEST_MODE, ${#REQUESTERS[@]} requesters"
    LIST=""
    for p in "${REQUESTERS[@]}"; do LIST="$LIST principal \"$p\";"; done
    echo "(record { test_mode = $TEST_MODE; requesters = vec {$LIST} })" > "$D/args/init"
    dfx_q canister install --network "$NET" --identity "$SETUP_NAME" --mode install --wasm "$WASM" --argument-file "$D/args/init" "$CANISTER" >/dev/null
  elif [ "$INSTALLED" != "$WASM_SHA" ]; then
    die "$CANISTER already holds another module ($INSTALLED); this script installs into an empty canister only"
  fi
  # Before anything is loaded into it: is it the build, and in the mode, that was asked for?
  step "what was installed"
  check_build
  [ "$FAILED" = 0 ] || die "the installed code is not what was to be installed: see FAIL above. Nothing was loaded into it."

  # ---- the verification keys --------------------------------------------------------------------------------------
  HAVE="$(read_back vkeys)"
  for key in "${KEYS[@]}"; do
    cid="$(basename "$key" .vk)"
    want="$(sha256_of "$key")"
    have="$(jq -c --arg c "$cid" '.[] | select(.circuit_id == $c) | .sha256' <<< "$HAVE" | hex_of)"
    [ "$have" = "$want" ] && continue
    step "set_vk $cid"
    echo "(\"$cid\", blob \"$(blob_literal "$key")\", variant { zk })" > "$D/args/set_vk"
    got="$(call set_vk "$D/args/set_vk" | jq -c '.Ok // empty' | hex_of)"
    [ "$got" = "$want" ] || die "set_vk $cid did not answer the key's sha256: $(call set_vk "$D/args/set_vk")"
  done

  # ---- the trust anchors ------------------------------------------------------------------------------------------
  for proposal in "${PROPOSALS[@]}"; do
    want="$(sha256_of "$proposal")"
    applied="$(change_log | jq -c '.[] | select(.kind == "csca_update") | .proposal_sha256' | while read -r b; do hex_of <<< "$b"; echo; done)"
    if grep -qx "$want" <<< "$applied"; then continue; fi
    step "propose_update and apply_update: $(basename "$proposal")"
    # the proposal as a Candid text: it is ASCII, so only the backslash, the quote and the final newline are escaped
    { printf '("'; sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' "$proposal" | tr '\n' '\001' | sed 's/\x01/\\n/g'; printf '")\n'; } > "$D/args/proposal"
    reply="$(call propose_update "$D/args/proposal")"
    id="$(jq -r '.Ok // empty' <<< "$reply")"
    [ -n "$id" ] || die "propose_update $(basename "$proposal"): $reply"
    echo "($id : nat64)" > "$D/args/apply"
    reply="$(call apply_update "$D/args/apply")"
    got="$(jq -c '.Ok.proposal_sha256 // empty' <<< "$reply" | hex_of)"
    [ "$got" = "$want" ] || die "apply_update $(basename "$proposal"): the text that arrived is not the file: $reply"
  done

  # ---- the requesters ---------------------------------------------------------------------------------------------
  LISTED="$(read_back requesters | jq -r '.[]')"
  for p in "${REQUESTERS[@]}"; do
    if grep -qx "$p" <<< "$LISTED"; then continue; fi
    step "add_requester $p"
    echo "(principal \"$p\")" > "$D/args/requester"
    reply="$(call add_requester "$D/args/requester")"
    [ "$(jq -r '.Ok.kind // empty' <<< "$reply")" = requester_add ] || die "add_requester $p: $reply"
  done
fi

# ---- reading everything back ----------------------------------------------------------------------------------------
step "reading back"
check_build
HAVE="$(read_back vkeys)"
check "verification keys" "$(jq 'length' <<< "$HAVE")" "${#KEYS[@]}"
for key in "${KEYS[@]}"; do
  cid="$(basename "$key" .vk)"
  check "key $cid ($(jq -r --arg c "$cid" '.[] | select(.circuit_id == $c) | .flavour | keys[0]' <<< "$HAVE"))" \
    "$(jq -c --arg c "$cid" '.[] | select(.circuit_id == $c) | .sha256' <<< "$HAVE" | hex_of)" "$(sha256_of "$key")"
done
CSCA_ROOT="$(read_back csca_root | hex_of)"
check "csca_root" "$CSCA_ROOT" "${IPP_EXPECT_CSCA_ROOT:-$CSCA_ROOT}"
ANCHORS="$(read_back status | jq -r .trust_anchors)"
if grep -q '"cert_sha256"' "${PROPOSALS[@]}"; then  # not `cat | grep -q`: under pipefail a cut-off cat reads as no match
  echo "  --   trust anchors: $ANCHORS (the proposals also remove certificates, so the number is not checked)"
else
  check "trust anchors" "$ANCHORS" "$(cat "${PROPOSALS[@]}" | grep -o '"der_b64"' | wc -l)"
fi
check "requesters" "$(sorted $(read_back requesters | jq -r '.[]'))" "$(sorted "${REQUESTERS[@]}")"
LOG_LENGTH="$(change_log | jq 'length')"
[ "$LOG_LENGTH" -lt 1000 ] || die "the change log has 1000 entries or more: this is not a canister this script has just set up"
if [ "$COMMAND" = setup ]; then
  check "controllers" "$(controllers)" "$(sorted "$FINAL" "$SETUP")"
  echo "  --   change log: $LOG_LENGTH entries"
else
  check "controllers" "$(controllers)" "$FINAL"
  # Nothing may have changed between the end of `setup` and the hand-over: not by the setup key, not by anyone.
  [ -f "$D/set_up" ] || die "$D has no record of a finished setup: run setup first"
  check "csca_root, as setup left it" "$CSCA_ROOT" "$(sed -n 1p "$D/set_up")"
  check "change log entries, as setup left them" "$LOG_LENGTH" "$(sed -n 2p "$D/set_up")"
fi
[ "$FAILED" = 0 ] || die "the canister is not as it should be: see FAIL above. Nothing was undone."

if [ "$COMMAND" = setup ]; then
  # what `check` compares with, after the final controller's command
  printf '%s\n%s\n' "$CSCA_ROOT" "$LOG_LENGTH" > "$D/set_up"
  cat <<EOF

The canister is set up. The setup identity $SETUP is still a controller.
The final controller now runs this one command, with its own dfx identity (its only signature):

  dfx canister --network $NET update-settings $CANISTER --set-controller $FINAL

Then check and clean up:

  IPP_NETWORK=$NET IPP_FINAL_CONTROLLER=$FINAL ... $0 check     (with the same variables as for setup)
EOF
else
  cat <<EOF

Done: $FINAL is the only controller of $CANISTER. The setup identity can do nothing to it any more.
The key of the setup identity $SETUP is in $D and goes with that folder.
If cycles were sent to it (on the IC, to create the canister), what is left of them is lost with the key: look first,
and move it if it is worth it:

  DFX_CONFIG_ROOT=$D/dfx dfx cycles balance --network $NET --identity $SETUP_NAME

Then: rm -rf $D
EOF
fi
