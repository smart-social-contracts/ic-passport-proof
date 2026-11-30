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
#   IPP_FILES_DIR          optional: a folder with the files the canister serves to the app (the circuits that
#                          circuits/scripts/build-app-assets writes, bn254_g1.dat and bn254_g2.dat of app/prover-native/
#                          srs.sh: 98 files, each named by its id). `setup` uploads what the canister still lacks, one
#                          chunk of 1 MiB per call, and stops if a file is not the one the canister's manifest names.
#                          It can be run again after an interruption. On the IC the canister pays for it: about 0.37T
#                          cycles for the ingress of the 169 MiB, so give IPP_CYCLES for that too (and run it in the same
#                          run as the install: until the chunks are in, copies sent by others are charged to the canister).
#                          `check` then also wants every file complete
#
# HARDWARE-KEY MODE (scripts/deploy-hardware-key.sh): the hardware key is the ONLY identity. It pays, creates the
# canister as its only controller and makes every change itself; there is no setup identity and no hand-over. Every
# read-back is an anonymous call, and so is every upload of the files (IPP_FILES_DIR), so the key signs only what
# changes something that only a controller may change.
#   IPP_HSM_KEY_ID         the key's PKCS#11 id (a YubiKey's PIV slot 9a is 01, 9c 02, 9d 03, 9e 04): sets the mode.
#                          `plaintext-stand-in` uses a plain key instead, on a local IC only, to test this mode
#   IPP_HSM_LIB            the PKCS#11 library (default /usr/lib/x86_64-linux-gnu/libykcs11.so)
#   DFX_HSM_PIN            the key's PIN, read by dfx (deploy-hardware-key.sh asks for it once)
#   IPP_CONVERT_ICP        before creating the canister, convert this much of the key's ICP into cycles (once)
#   IPP_FINAL_CONTROLLER   optional in this mode: if set, it must be the hardware key's principal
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
HW="${IPP_HSM_KEY_ID:-}"
[ -n "$FINAL" ] || [ -n "$HW" ] || die "IPP_FINAL_CONTROLLER is not set: the principal that controls the canister in the end"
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
# json_only: the JSON value in what `dfx canister call --output json` printed. On the IC with a hardware key, a call's
# stdout once did not parse although the call had worked (the first set_vk after a touch: the canister's change log
# shows it applied); so the first line that starts a JSON value is taken, and anything around it is ignored. The raw
# output stays in $D/last_reply for error messages.
json_only() {
  python3 -I -c '
import json, sys
lines = sys.stdin.read().splitlines(keepends=True)
for i, line in enumerate(lines):
    s = line.lstrip()
    if s and s[0] in "{[":
        try:
            print(json.dumps(json.JSONDecoder().raw_decode("".join(lines[i:]).lstrip())[0]))
            sys.exit(0)
        except ValueError:
            pass
sys.exit(1)'
}
# retrying <what> <output file> <command...>: the command, with its output in the file, tried again after a failure, up
# to 6 times over about 2.5 minutes. Only for what is safe to send twice: the anonymous reads, and the uploads (a chunk
# that did arrive the first time is turned away as "already stored", which send_chunk takes as stored; that answer
# ends the retries). Never for `call`: what the setup identity signs is sent once. Why: on the IC, a DNS lookup failed
# for a few seconds in the middle of the upload (30 Nov 2026), and the run stopped there.
retrying() {
  local what=$1 out=$2 try wait; shift 2
  for try in 1 2 3 4 5 6; do
    if "$@" > "$out" 2> "$D/dfx.err"; then return 0; fi
    if grep -q "already stored" "$D/dfx.err" || [ "$try" = 6 ]; then return 1; fi
    wait=$((5 << (try - 1)))
    echo "  ($what failed, trying again in $wait s: $(grep -m1 'Caused by' "$D/dfx.err" || tail -n1 "$D/dfx.err"))" >&2
    sleep "$wait"
  done
}
# call <method> <candid argument file> : an update call by the setup identity; prints the reply as JSON
call() {
  dfx_q canister call --network "$NET" --identity "$SETUP_NAME" --update --output json --argument-file "$2" "$CANISTER" "$1" > "$D/last_reply"
  json_only < "$D/last_reply" || die "$1: no JSON reply in dfx's output: $(cat "$D/last_reply")"
}
# anon_call <method> <candid argument file> : the same by the anonymous principal, so that a hardware key need not sign it
anon_call() {
  retrying "$1" "$D/last_reply" dfx canister call --network "$NET" --identity anonymous --update --output json \
    --argument-file "$2" "$CANISTER" "$1" || { cat "$D/dfx.err" >&2; die "dfx canister call $1 failed"; }
  json_only < "$D/last_reply" || die "$1: no JSON reply in dfx's output: $(cat "$D/last_reply")"
}
# read_back <method> : a call without arguments. It is sent as an update, so that the answer is certified.
read_back() { echo '()' > "$D/args/empty"; anon_call "$1" "$D/args/empty"; }
# read_files: the canister's `files`, as a QUERY by the anonymous principal: the canister does not let it in as an update
# (it is read as a query), so the answer is not certified. That does not matter here: the files are checked against
# their own sha256 before they are sent, the reply to every upload (an update) says that its chunk is no longer
# missing, and the app checks what it downloads against the hashes it was built with.
read_files() {
  echo '()' > "$D/args/empty"
  retrying files "$D/files_reply" dfx canister call --network "$NET" --identity anonymous --query --output json \
    --argument-file "$D/args/empty" "$CANISTER" files || { cat "$D/dfx.err" >&2; die "dfx canister call files failed"; }
  json_only < "$D/files_reply" || die "files: no JSON reply in dfx's output: $(cat "$D/files_reply")"
}
sha256_of() { sha256sum "$1" | cut -d' ' -f1; }
# The hex of a blob in dfx's JSON output (a list of bytes); nothing for no input.
hex_of() { jq -r 'map(. as $b | "0123456789abcdef" | .[($b / 16 | floor):($b / 16 | floor) + 1] + .[($b % 16):($b % 16) + 1]) | join("")'; }
blob_literal() { od -An -v -tx1 "$1" | tr -d ' \n' | sed 's/../\\&/g'; }
# canister_info: `dfx canister info` (a read of the IC's state, by nobody in particular), into $D/info
canister_info() {
  retrying "canister info" "$D/info" dfx canister info --network "$NET" "$CANISTER" \
    || { cat "$D/dfx.err" >&2; die "dfx canister info failed"; }
}
controllers() { canister_info; sed -n 's/^Controllers: //p' "$D/info" | tr ' ' '\n' | sort | tr '\n' ' ' | sed 's/ $//'; }
module_hash() { canister_info; sed -n 's/^Module hash: \(0x\)\{0,1\}//p' "$D/info"; }
sorted() { printf '%s\n' "$@" | sed '/^$/d' | sort | tr '\n' ' ' | sed 's/ $//'; }
# The change log, which a new deployment fills with far fewer entries than one page holds.
change_log() { echo '(0 : nat64, 1000 : nat32)' > "$D/args/log"; anon_call change_log "$D/args/log"; }

# ---- files: what upload_chunk takes --------------------------------------------------------------------------------
FILES_DIR="${IPP_FILES_DIR:-}"
CHUNK_BYTES=1048576
# The LEB128 encoding of a number, as hex.
leb128() {
  local n=$1 out="" b
  while :; do
    b=$((n & 127)); n=$((n >> 7))
    if [ "$n" -gt 0 ]; then out="$out$(printf %02x $((b | 128)))"; else out="$out$(printf %02x "$b")"; break; fi
  done
  printf %s "$out"
}
hex_dump() { od -An -v -tx1 | tr -d ' \n'; }
# send_chunk <file id> <index>: upload_chunk(file_id, index, chunk) with the chunk read from IPP_FILES_DIR. A chunk is
# 1 MiB, too much for a command line, so the argument is given to dfx as the Candid message itself, in hex (--type raw):
# "DIDL", one type (vec nat8), three arguments (text, nat32, that type), then their values.
send_chunk() {
  local id=$1 index=$2 chunk="$D/args/chunk.bin"
  dd if="$FILES_DIR/$id" of="$chunk" bs="$CHUNK_BYTES" skip="$index" count=1 status=none
  {
    printf 4449444c016d7b03717900
    leb128 "${#id}"; printf %s "$id" | hex_dump
    printf %02x%02x%02x%02x $((index & 255)) $(((index >> 8) & 255)) $(((index >> 16) & 255)) $(((index >> 24) & 255))
    leb128 "$(stat -L -c %s "$chunk")"; hex_dump < "$chunk"
  } > "$D/args/chunk.hex"
  # Anonymously, whoever the setup identity is: upload_chunk is open to anyone and the canister pays for the ingress, so
  # no key need sign it (a hardware key would otherwise sign all 243).
  # A chunk the canister has already is turned away at its door, which dfx reports as a failure: that is not one here.
  # (Four chunks occur in two files, and are stored once: the second file's copy is stored when the first's was.)
  if retrying "upload_chunk $id $index" "$D/chunk_reply" dfx canister call --network "$NET" --identity anonymous \
      --update --output json --type raw --argument-file "$D/args/chunk.hex" "$CANISTER" upload_chunk; then
    json_only < "$D/chunk_reply" || die "upload_chunk $id $index: no JSON reply in dfx's output: $(cat "$D/chunk_reply")"
  elif grep -q "already stored" "$D/dfx.err"; then
    echo '{"Err":"already stored"}'
  else
    cat "$D/dfx.err" >&2; die "dfx canister call upload_chunk failed"
  fi
}
# upload_files: every chunk the canister does not hold yet, and a stop at the first that it does not take.
upload_files() {
  local listed id entry bytes want index reply
  listed="$(read_files)"
  # Every file is checked against the canister's manifest before anything is sent.
  for id in $(jq -r '.[].file_id' <<< "$listed"); do
    entry="$(jq -c --arg f "$id" '.[] | select(.file_id == $f)' <<< "$listed")"
    bytes="$(jq -r .bytes <<< "$entry" | tr -d '_"')"
    want="$(jq -c .sha256 <<< "$entry" | hex_of)"
    [ -f "$FILES_DIR/$id" ] || die "IPP_FILES_DIR has no file $id"
    { [ "$(stat -L -c %s "$FILES_DIR/$id")" = "$bytes" ] && [ "$(sha256_of "$FILES_DIR/$id")" = "$want" ]; } \
      || die "$FILES_DIR/$id is not the file of the canister's manifest ($bytes bytes, sha256 $want)"
  done
  for id in $(jq -r '.[].file_id' <<< "$listed"); do
    local missing
    # What is missing is read again for each file: a chunk another file shares may have been stored with that file.
    missing="$(read_files | jq -r --arg f "$id" '.[] | select(.file_id == $f) | .missing[]' | tr -d '_"')"
    [ -n "$missing" ] || continue
    step "files: $id, $(wc -w <<< "$missing") chunks to send"
    for index in $missing; do
      reply="$(send_chunk "$id" "$index")"
      # accepted: the chunk is no longer missing. (One that was stored in the meantime is turned away: that is as good.)
      [ "$(jq --argjson i "$index" 'if .Ok then (.Ok.missing | index($i) == null) else (.Err | test("already stored")) end' <<< "$reply")" = true ] \
        || die "upload_chunk $id $index was not taken: $reply"
    done
  done
}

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
if [ -n "$HW" ]; then
  SETUP_NAME=ipp-hardware-key
  if ! dfx identity list 2>/dev/null | grep -qx "$SETUP_NAME"; then
    if [ "$HW" = plaintext-stand-in ]; then
      [ "$NET" != ic ] || die "the plaintext stand-in for a hardware key is for tests on a local IC only"
      dfx_q identity new "$SETUP_NAME" --storage-mode plaintext >/dev/null
    else
      dfx_q identity new "$SETUP_NAME" --hsm-pkcs11-lib-path "${IPP_HSM_LIB:-/usr/lib/x86_64-linux-gnu/libykcs11.so}" --hsm-key-id "$HW" >/dev/null
    fi
  fi
  SETUP="$(setup_principal)"
  [ -z "$FINAL" ] || [ "$FINAL" = "$SETUP" ] || die "IPP_FINAL_CONTROLLER is $FINAL, but the hardware key's principal is $SETUP"
  FINAL="$SETUP"
  WANT_CONTROLLERS="$FINAL"
  echo "signing identity $SETUP: the hardware key, which will be the only controller"
else
  if ! dfx identity list 2>/dev/null | grep -qx "$SETUP_NAME"; then
    [ "$COMMAND" = setup ] || die "the setup identity is gone from $D"
    dfx_q identity new "$SETUP_NAME" --storage-mode plaintext >/dev/null
  fi
  SETUP="$(setup_principal)"
  [ "$SETUP" != "$FINAL" ] || die "the final controller must not be the setup identity"
  WANT_CONTROLLERS="$(sorted "$FINAL" "$SETUP")"
fi

if [ -f "$D/canister_id" ]; then
  CANISTER="$(cat "$D/canister_id")"
elif [ -n "${IPP_CANISTER_ID:-}" ]; then
  CANISTER="$IPP_CANISTER_ID"
else
  if [ -n "$HW" ] && [ -n "${IPP_CONVERT_ICP:-}" ] && [ ! -f "$D/converted" ]; then
    # Never twice by itself: if a conversion was started and not confirmed (a timeout, an interruption), the ICP may
    # already be cycles. A person looks at both balances before anything is converted again.
    [ ! -f "$D/converting" ] || die "a conversion of $(cat "$D/converting") ICP was started and not confirmed. Look first:
  DFX_CONFIG_ROOT=$D/dfx DFX_CACHE_ROOT=$D/dfx dfx cycles balance --network $NET --identity $SETUP_NAME
  DFX_CONFIG_ROOT=$D/dfx DFX_CACHE_ROOT=$D/dfx dfx ledger balance --network $NET --identity $SETUP_NAME
If the cycles arrived: echo $IPP_CONVERT_ICP > $D/converted. If not: rm $D/converting. Then run setup again."
    step "converting $IPP_CONVERT_ICP ICP of $SETUP into cycles"
    echo "$IPP_CONVERT_ICP" > "$D/converting"
    dfx_q cycles convert --amount "$IPP_CONVERT_ICP" --network "$NET" --identity "$SETUP_NAME" >/dev/null
    echo "$IPP_CONVERT_ICP" > "$D/converted"
    echo "  cycles of $SETUP now: $(dfx cycles balance --network "$NET" --identity "$SETUP_NAME" 2>/dev/null || echo '?')"
  fi
  if [ -n "$HW" ]; then
    step "creating the canister, controlled by $FINAL (the hardware key) only"
    dfx_q canister create registry --network "$NET" --identity "$SETUP_NAME" --no-wallet \
      --controller "$FINAL" ${IPP_CYCLES:+--with-cycles "$IPP_CYCLES"} >/dev/null
  else
    step "creating the canister, controlled by $FINAL (final) and $SETUP (setup)"
    dfx_q canister create registry --network "$NET" --identity "$SETUP_NAME" --no-wallet \
      --controller "$FINAL" --controller "$SETUP" ${IPP_CYCLES:+--with-cycles "$IPP_CYCLES"} >/dev/null
  fi
  CANISTER="$(dfx_q canister id registry --network "$NET")"
fi
echo "$CANISTER" > "$D/canister_id"
echo "canister $CANISTER on $NET; deployment folder $D"

if [ "$COMMAND" = setup ]; then
  [ "$(controllers)" = "$WANT_CONTROLLERS" ] || die "the controllers of $CANISTER are '$(controllers)', not '$WANT_CONTROLLERS'"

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
    got="$(call set_vk "$D/args/set_vk" | jq -c '.Ok // empty' | hex_of)" || got=""
    if [ "$got" != "$want" ]; then
      # What the canister holds decides, read back anonymously (certified); the call is never sent twice.
      have="$(read_back vkeys | jq -c --arg c "$cid" '.[] | select(.circuit_id == $c) | .sha256' | hex_of)"
      [ "$have" = "$want" ] || die "set_vk $cid: the canister holds '${have:-no key}' for it, not $want. dfx printed: $(cat "$D/last_reply")"
      echo "  (the reply did not show the key's sha256, but the canister holds it)"
    fi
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

  # ---- the files --------------------------------------------------------------------------------------------------
  if [ -n "$FILES_DIR" ]; then upload_files; fi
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
if [ -n "$FILES_DIR" ]; then
  check "files not complete" "$(read_files | jq '[.[] | select(.complete | not)] | length')" 0
fi
LOG_LENGTH="$(change_log | jq 'length')"
[ "$LOG_LENGTH" -lt 1000 ] || die "the change log has 1000 entries or more: this is not a canister this script has just set up"
if [ "$COMMAND" = setup ]; then
  check "controllers" "$(controllers)" "$WANT_CONTROLLERS"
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
  if [ -n "$HW" ]; then
    cat <<EOF

Done: $CANISTER on $NET is set up, and $FINAL (the hardware key) is its only controller.
Cycles left with the key: $(dfx cycles balance --network "$NET" --identity "$SETUP_NAME" 2>/dev/null || echo "? (no cycles ledger on this network)")
The folder $D holds no secret (the key stays on the hardware): only the record of this deployment.
EOF
    exit 0
  fi
  cat <<EOF

The canister is set up. The setup identity $SETUP is still a controller.
The final controller now runs this one command, with its own dfx identity (its only signature):

  dfx canister --network $NET update-settings $CANISTER --set-controller $FINAL

Then check and clean up:

  IPP_NETWORK=$NET IPP_FINAL_CONTROLLER=$FINAL ... $0 check     (with the same variables as for setup)
EOF
elif [ -n "$HW" ]; then
  echo
  echo "Checked: $CANISTER on $NET is as set up, and $FINAL (the hardware key) is its only controller."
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
