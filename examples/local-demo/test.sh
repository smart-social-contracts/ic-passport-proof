#!/usr/bin/env bash
# The end-to-end test of deploy-test-registry and answer, on a local IC of its own (port $IPP_LOCAL_PORT, default 4960; it
# stops and says so if something else holds the port). With a requester key made here (a throwaway dfx identity in the
# build folder) it deploys the registry in test mode, creates requests, answers them with the made-up passports, and reads
# the results back as the requester:
#   - a request answered by ecdsa_noaa turns Verified, with environment "test"; the registry has been deployed by the script
#     (and the second run of it resumes, with the same id);
#   - answering a request id that does not exist, or that was answered already, fails;
#   - the same passport answering a second request of the same requester and scope is refused, and that request stays open;
#   - rsa_aa without the chip's proof, then with it, in one scope: the second answer supersedes the first.
# Run it from anywhere: examples/local-demo/test.sh. About three minutes once the tools and the wasm are built; CI runs it
# in the canisters workflow. IPP_BUILD is the build folder (default as for the scripts).
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
. "$D/lib.sh"
B="$(build_dir "")"
PORT="${IPP_LOCAL_PORT:-4960}"
NET="http://127.0.0.1:$PORT"
IC_PID="$B/test-ic.pid"
FAILED=0

pass() { echo "  ok   $1"; }
fail() { echo "  FAIL $1"; FAILED=1; }
# expect <what> <value> <wanted>
expect() { if [ "$2" = "$3" ]; then pass "$1: $2"; else fail "$1: is '$2', wanted '$3'"; fi; }

# The local IC (canisters/scripts/deploy-local.sh) is only the network here: the registry it installs is not used.
# The sandbox ends with its parent, so setsid --fork hands it to init.
start_ic() {
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
    echo "test.sh: port $PORT is taken by something that is not this test's; nothing was started." >&2
    exit 1
  fi
  rm -f "$IC_PID" "$B/test-ic.log" "$B/deploy-local/canisters.json"
  IPP_BUILD="$B" IPP_LOCAL_PORT="$PORT" IPP_LOCAL_FOREVER=1 \
    setsid --fork sh -c 'echo $$ >"$0"; exec "$@"' "$IC_PID" "$R/canisters/sandbox.sh" bash scripts/deploy-local.sh </dev/null >"$B/test-ic.log" 2>&1
  for _ in $(seq 600); do
    if [ -f "$B/deploy-local/canisters.json" ] && curl -sf "$NET/api/v2/status" -o /dev/null; then return; fi
    sleep 1
  done
  echo "test.sh: the local IC did not come up; see $B/test-ic.log" >&2
  exit 1
}
stop_ic() {
  # Only the process this test started: the sandbox's bwrap, or (in CI, without a sandbox) deploy-local's own.
  if [ -s "$IC_PID" ] && grep -qaE 'bwrap|deploy[-_]local' "/proc/$(cat "$IC_PID")/cmdline" 2>/dev/null; then kill "$(cat "$IC_PID")"; fi
  rm -f "$IC_PID"
}

# dfx, in a configuration of its own, as the requester (or by name: --identity)
export DFX_WARNING=-mainnet_plaintext_identity
dfx_here() {
  IPP_BUILD="$B" IPP_NETWORK="$NET" "$R/canisters/sandbox.sh" env DFX_CONFIG_ROOT="$B/test/dfx" DFX_CACHE_ROOT="$B/test/dfx" dfx "$@"
}
json() { python3 -I -c "import json, sys; value = json.load(sys.stdin); print($1)"; }

ensure_build "$B" wasm
trap stop_ic EXIT
echo "== a local IC on port $PORT"
start_ic

echo "== the requester's key, and the registry"
mkdir -p "$B/test/dfx/.config/dfx"
[ -f "$B/test/dfx/.config/dfx/config.json" ] || echo '{"telemetry":"off"}' >"$B/test/dfx/.config/dfx/config.json"
dfx_here identity list 2>/dev/null | grep -qx requester || dfx_here identity new requester --storage-mode plaintext >/dev/null 2>&1
REQUESTER="$(dfx_here identity get-principal --identity requester 2>/dev/null)"
REGISTRY="$("$D/deploy-test-registry" --network "$NET" --requesters "$REQUESTER" --build "$B" --fresh 2>"$B/test-deploy.log")" \
  || { cat "$B/test-deploy.log" >&2; echo "test.sh: deploy-test-registry failed" >&2; exit 1; }
pass "deploy-test-registry printed the canister id $REGISTRY"
expect "a second run resumes with the same id" "$("$D/deploy-test-registry" --network "$NET" --requesters "$REQUESTER" --build "$B" 2>/dev/null)" "$REGISTRY"

# new_request <scope>: a request of the requester for age 18, 15 minutes open; prints its id
new_request() {
  local expires
  expires=$((($(date +%s) + 900) * 1000000000))
  dfx_here canister call --network "$NET" --identity requester --update --output json "$REGISTRY" create_request \
    "(record { scope = \"$1\"; mask = 2 : nat8; min_age = 18 : nat8; expires_at_ns = $expires : nat64; return_url = null })" | json 'value["Ok"]'
}
# status_of <request id>: what the requester reads back
status_of() {
  dfx_here canister call --network "$NET" --identity requester --update --output json "$REGISTRY" result "($1 : nat64)" |
    json 'list(value[0]["status"])[0] + " " + value[0]["environment"] + " " + (list(value[0]["verified"][0]["chip_auth"])[0] if value[0]["verified"] else "-") + " " + (str(value[0]["superseded_by"][0]) if value[0]["superseded_by"] else "-")'
}
# answer <request id> [options]: the script under test; its output goes to $B/test-answer.log
answer() { "$D/answer" "$REGISTRY" "$1" --network "$NET" --build "$B" "${@:2}" >"$B/test-answer.log" 2>&1; }

echo "== ecdsa_noaa answers a request"
REQUEST="$(new_request valencia-membership)"
if answer "$REQUEST" --profile ecdsa_noaa; then pass "answer exits 0"; else fail "answer exits non-zero: $(cat "$B/test-answer.log")"; fi
expect "the requester reads status, environment, chip level, superseded by" "$(status_of "$REQUEST")" "Verified test none_unsupported -"

echo "== wrong answers fail"
if answer 1 --profile ecdsa_noaa; then fail "a request id that does not exist was answered"; else pass "answer exits non-zero for a request that does not exist: $(cat "$B/test-answer.log")"; fi
if answer "$REQUEST" --profile ecdsa_noaa; then fail "a request that was answered already was answered again"; else pass "answer exits non-zero for a request that is answered: $(cat "$B/test-answer.log")"; fi
OTHER="$(new_request valencia-membership)"
if answer "$OTHER" --profile ecdsa_noaa; then fail "the same passport was accepted twice in one scope"; else
  if grep -q 'nullifier used' "$B/test-answer.log"; then pass "the same passport, the same scope: refused ($(cat "$B/test-answer.log"))"; else fail "refused for another reason: $(cat "$B/test-answer.log")"; fi
fi
expect "the refused request is still open" "$(status_of "$OTHER" | cut -d' ' -f1)" "Open"

echo "== rsa_aa: without the chip, then with it, in one scope"
WEAK="$(new_request chip-level)"
STRONG="$(new_request chip-level)"
if answer "$WEAK" --profile rsa_aa --noaa; then pass "rsa_aa --noaa answers"; else fail "rsa_aa --noaa: $(cat "$B/test-answer.log")"; fi
if answer "$STRONG" --profile rsa_aa; then pass "rsa_aa answers with the chip's proof"; else fail "rsa_aa: $(cat "$B/test-answer.log")"; fi
expect "the first answer" "$(status_of "$WEAK")" "Superseded test aa_skipped $STRONG"
expect "the second answer" "$(status_of "$STRONG")" "Verified test aa_fresh -"

[ "$FAILED" = 0 ] || { echo "test.sh: FAILED"; exit 1; }
echo "test.sh: all passed"
