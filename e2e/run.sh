#!/usr/bin/env bash
# The host end-to-end test: the whole system on one machine, the app's core and the phone's prover included.
# SYNTHETIC TEST DATA ONLY: a test-mode registry, the synthetic passports of tools/synthetic-passport, and their
# made-up trust anchors. Every result says environment = "test". See e2e/README.md.
#
#   e2e/run.sh
#
# Steps (each timed; the table at the end has them all):
#   1. build: the canister wasm files, libippprover.so for this machine, the SRS, the app's circuit files
#   2. start canisters/scripts/deploy-local.sh (PocketIC with its HTTP gateway; verifier and test-mode registry)
#   3. examples/requester: four requests
#   4. the JVM test app/core/.../e2e/HostEndToEndTest (Gradle task :core:e2eTest): for each request the app's core
#      fetches request_info with a certified call, checks it for consent, replays the synthetic chip (Active
#      Authentication by the synthetic-passport tool), builds the witnesses, proves over JNI, registers and submits;
#      then replays the proof
#   5. examples/requester reads the results; the checks below must hold
#
# Environment:
#   IPP_E2E_BUILD                 build folder (default ~/dev/ic-passport-proof-build/e2e)
#   IPP_E2E_CANISTER_ARTIFACTS    a canister build folder (canisters/README.md) whose pocket-ic, ipp_verifier.wasm and
#                                 registry.wasm to copy instead of building them; the registry's sources are checked
#   GRADLE, TOOLS, GRADLE_RO_DEP_CACHE   passed to app/tools/sandbox.sh (Gradle distribution, JDK and SDK, read-only
#                                 dependency cache of another build folder)
# Third-party code runs in each area's sandbox (canisters/, circuits/, app/prover-native/, app/tools/); with CI=true
# (a throwaway runner) it runs directly, and the workflow puts the toolchains on PATH (.github/workflows/e2e.yml).
set -euo pipefail
E2E="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$E2E/.." && pwd)"
B="${IPP_E2E_BUILD:-$HOME/dev/ic-passport-proof-build/e2e}"
mkdir -p "$B/run" "$B/canister" "$B/prover" "$B/circuits"
B="$(cd "$B" && pwd)"
RUN="$B/run"
CB="$B/canister"                 # the canisters' build folder (IPP_BUILD): tools, wasm files, deploy-local, requester
TIMINGS="$RUN/timings.tsv"
: > "$TIMINGS"
CI_RUN=$([ "${CI:-}" = "true" ] && echo 1 || echo 0)

say() { printf '\n== %s\n' "$*"; }
fail() { printf '\nE2E FAILED: %s\n' "$*" >&2; exit 1; }
step() { # name command...: runs the command and records its wall time
  local name="$1" t0 t1
  shift
  say "$name"
  t0=$(date +%s.%N)
  "$@"
  t1=$(date +%s.%N)
  printf '%s\t%s\n' "$name" "$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.1f", b - a }')" >> "$TIMINGS"
}

# --- sandboxes: each area's own; CI runs the commands directly ------------------------------------------------------
in_canisters() { IPP_BUILD="$CB" IPP_NO_PROVER=1 "$REPO/canisters/sandbox.sh" "$@"; }
in_circuits() {
  if [ "$CI_RUN" = 1 ]; then (cd "$REPO" && "$@"); else B="$B/circuits" "$REPO/circuits/sandbox.sh" "$@"; fi
}
in_prover() { # with the prover's pinned Rust (app/prover-native/TOOLCHAIN) from rustup
  local rust
  rust="$(. "$REPO/app/prover-native/TOOLCHAIN" && echo "$RUST_VERSION")"
  if [ "$CI_RUN" = 1 ]; then (cd "$REPO" && B="$B/prover" RUSTUP_TOOLCHAIN="$rust" "$@")
  else B="$B/prover" RUSTUP_TOOLCHAIN="$rust" "$REPO/app/prover-native/sandbox.sh" "$@"; fi
}
in_gradle() {
  if [ "$CI_RUN" = 1 ]; then (cd "$REPO/app" && . tools/env.sh && "$@")
  else B="$B" "$REPO/app/tools/sandbox.sh" "$@"; fi
}
# Gradle as app/tools/build.sh runs it (no daemon, no caches that skip work), for the core module only: a JVM test needs
# neither the Android modules configured nor build.sh's APK assets (SRS, Tesseract) fetched into the checkout.
core_gradle() { in_gradle gradle --no-daemon --no-build-cache --no-configuration-cache --console=plain --configure-on-demand "$@"; }

free_gb=$(df -Pk "$B" | awk 'NR == 2 { print int($4 / 1048576) }')
[ "$free_gb" -ge 3 ] || fail "only $free_gb GB free in $B; the first run needs about 2 GB"

# --- 1. build ----------------------------------------------------------------------------------------------------------
canisters() {
  if [ -n "${IPP_E2E_CANISTER_ARTIFACTS:-}" ]; then
    local A="$IPP_E2E_CANISTER_ARTIFACTS"
    # The registry wasm embeds its Python sources: every source file of this checkout must be in it, unchanged.
    python3 - "$A/registry/registry.wasm" "$REPO/canisters/registry/src" <<'EOF'
import pathlib, sys
wasm = pathlib.Path(sys.argv[1]).read_bytes()
stale = [str(p) for p in sorted(pathlib.Path(sys.argv[2]).rglob("*.py")) if repr(p.read_text()).encode() not in wasm]
sys.exit("registry.wasm is not built from this checkout: %s" % stale if stale else 0)
EOF
    mkdir -p "$CB/home/bin" "$CB/registry" "$CB/target/wasm32-unknown-unknown/release"
    cp "$A/home/bin/pocket-ic" "$CB/home/bin/pocket-ic"
    cp "$A/registry/registry.wasm" "$CB/registry/registry.wasm"
    cp "$A/target/wasm32-unknown-unknown/release/ipp_verifier.wasm" "$CB/target/wasm32-unknown-unknown/release/"
    echo "copied pocket-ic, registry.wasm and ipp_verifier.wasm from $A"
  else
    in_canisters bash scripts/fetch-tools.sh
    in_canisters bash scripts/build.sh
  fi
}

prover_key() { # what the host library is built from
  (cd "$REPO" && git ls-files --cached --others --exclude-standard app/prover-native circuits/TOOLCHAIN e2e/prover-host.sh e2e/host \
    | grep -v '\.md$' | sort | xargs sha256sum | sha256sum | cut -c1-64)
}
prover() {
  local key
  key="$(prover_key)"
  if [ -f "$B/prover/host/libippprover.so" ] && [ "$(cat "$B/prover/host/stamp" 2>/dev/null)" = "$key" ]; then
    echo "libippprover.so is built from these sources already ($B/prover/host)"
    return
  fi
  in_prover bash -c 'e2e/prover-host.sh "$B/host"'
  echo "$key" > "$B/prover/host/stamp"
}

circuit_files() {
  local out="$B/circuits/assets"   # inside the circuits sandbox's build folder
  if cmp -s "$out/manifest.json" "$REPO/circuits/app-assets.manifest.json"; then
    echo "circuit files already built ($out); the test checks each against the manifest"
    return
  fi
  in_circuits bash -c "circuits/install-toolchain.sh \"\$HOME/bin\" && circuits/deps.sh fetch && circuits/scripts/build-app-assets '$out'"
  cmp "$out/manifest.json" "$REPO/circuits/app-assets.manifest.json" \
    || fail "the circuit files differ from circuits/app-assets.manifest.json"
}

srs() { "$REPO/app/prover-native/srs.sh" "$B/srs"; }

requester_venv() {
  local V="$CB/requester/venv"
  mkdir -p "$CB/requester"
  [ -x "$V/bin/python" ] || in_canisters python3 -m venv "$V"
  in_canisters "$V/bin/python" -m pip install -q --disable-pip-version-check --require-hashes --no-deps --only-binary :all: \
    -r "$REPO/examples/requester/requirements.txt"
  in_canisters bash -c "cd '$REPO/examples/requester' && '$V/bin/python' -m unittest discover -s tests"
}

deploy_local_binary() { in_canisters cargo build -q --locked -p ipp_pocketic_tests --bin deploy_local; }

gradle_compile() { core_gradle :core:testClasses; }

step "build: canister wasm files" canisters
step "build: libippprover.so for this machine" prover
step "build: SRS (2^19 points, sha256 checked)" srs
step "build: circuit files (build-app-assets, checked against the manifest)" circuit_files
step "build: deploy_local" deploy_local_binary
step "build: requester (pinned wheels) and its unit tests" requester_venv
step "build: the app's core and its tests (Gradle)" gradle_compile

# --- 2. the local IC -----------------------------------------------------------------------------------------------
DEPLOY_PID=""
cleanup() {
  exec 3>&- 2>/dev/null || true
  if [ -n "$DEPLOY_PID" ]; then
    for _ in $(seq 20); do kill -0 "$DEPLOY_PID" 2>/dev/null || break; sleep 1; done
    kill "$DEPLOY_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

start_ic() {
  local json="$CB/deploy-local/canisters.json"
  rm -f "$json" "$RUN/deploy.stdin"
  mkfifo "$RUN/deploy.stdin"
  # deploy_local runs until its stdin closes: this script holds the FIFO open (fd 3) and closes it on exit.
  in_canisters bash scripts/deploy-local.sh < "$RUN/deploy.stdin" > "$RUN/deploy-local.log" 2>&1 &
  DEPLOY_PID=$!
  exec 3> "$RUN/deploy.stdin"
  for _ in $(seq 600); do
    [ -s "$json" ] && grep -q "Running" "$RUN/deploy-local.log" && break
    kill -0 "$DEPLOY_PID" 2>/dev/null || { cat "$RUN/deploy-local.log"; fail "deploy-local.sh stopped"; }
    sleep 0.5
  done
  [ -s "$json" ] || fail "deploy-local.sh did not come up"
  cat "$json"
}
step "deploy-local.sh: PocketIC, verifier, test-mode registry, keys and trust anchors" start_ic
LOCAL="$CB/deploy-local/canisters.json"

# --- 3. requests -----------------------------------------------------------------------------------------------------
REQUESTER_ID="$CB/requester/identity.pem"
rm -f "$REQUESTER_ID"                       # a new requester for every run
requester() { in_canisters "$CB/requester/venv/bin/python" "$REPO/examples/requester/requester.py" --local "$LOCAL" --identity "$REQUESTER_ID" "$@"; }

declare -A REQUEST
create() { # key, then create-request options
  local key="$1" out
  shift
  out="$(requester create-request --expires-in 1h --json "$@")"
  echo "$out"
  REQUEST[$key]="$(jq -r .request_id <<<"$out")"
  [ "$(jq -r .environment <<<"$out")" = "test" ] || fail "the registry is not in test mode"
}
step "requester: create-request rsa_aa (nationality, age 18, not expired, require AA)" \
  create rsa_aa --scope e2e-test --nationality --min-age 18 --not-expired --require-aa
step "requester: create-request ecdsa_noaa (nationality, age 18, not expired)" \
  create ecdsa_noaa --scope e2e-test-noaa --nationality --min-age 18 --not-expired
step "requester: create-request ecdsa_noaa with require AA (must be refused)" \
  create ecdsa_require_aa --scope e2e-test-noaa-aa --nationality --min-age 18 --not-expired --require-aa
step "requester: create-request for the replay check (same scope as rsa_aa)" \
  create rebind --scope e2e-test --nationality --min-age 18 --not-expired --require-aa
requester create-request --scope e2e-test-qr --nationality --expires-in 2m --qr   # what a requester shows a phone

# --- 4. the app's core, end to end -----------------------------------------------------------------------------------
SETTINGS="$RUN/e2e.json"
cat > "$SETTINGS" <<EOF
{
  "canisters_json": "$LOCAL",
  "prover_library": "$B/prover/host/libippprover.so",
  "srs_dir": "$B/srs",
  "circuits_dir": "$B/circuits/assets",
  "report": "$RUN/report.json",
  "request_rsa_aa": "${REQUEST[rsa_aa]}",
  "request_ecdsa_noaa": "${REQUEST[ecdsa_noaa]}",
  "request_ecdsa_require_aa": "${REQUEST[ecdsa_require_aa]}",
  "request_rebind": "${REQUEST[rebind]}"
}
EOF
rm -f "$RUN/report.json"
step "app core: HostEndToEndTest (all four scenarios; its own step times are below)" \
  core_gradle :core:e2eTest -Pipp.e2e="$SETTINGS"
[ -s "$RUN/report.json" ] || fail "the JVM test wrote no report"

# --- 5. the requester reads the results ------------------------------------------------------------------------------
check_result() { # key, expected chip_auth
  local out
  out="$(requester result "${REQUEST[$1]}" --timeout 60 --json)"
  echo "$out"
  jq -e --arg chip "$2" '.status == "Verified" and .environment == "test"
      and .verified.nationality == "UTO" and .verified.age_over == 18 and .verified.expiry_checked == true
      and .verified.chip_auth == $chip and .verified.environment == "test"' <<<"$out" >/dev/null \
    || fail "request $1: the result is not what the proof should show"
  # The requester's certified answer and the phone's certified reply of submit_proof must agree.
  [ "$(jq -r .verified.nullifier <<<"$out")" = "$(jq -r --arg k "$1" '.results[$k].nullifier' "$RUN/report.json")" ] \
    || fail "request $1: the requester and the app see different identifiers"
}
check_open() {
  local out
  out="$(requester result "${REQUEST[$1]}" --timeout 0 --json)"
  echo "$out"
  jq -e '.status == "Open" and (.verified == null)' <<<"$out" >/dev/null || fail "request $1 should still be open, unanswered"
}
step "requester: result rsa_aa (UTO, age 18, aa_fresh, test)" check_result rsa_aa aa_fresh
step "requester: result ecdsa_noaa (UTO, age 18, none_unsupported, test)" check_result ecdsa_noaa none_unsupported
step "requester: the require-AA request is still open, nothing was answered" check_open ecdsa_require_aa
step "requester: the replay target is still open" check_open rebind
requester result "${REQUEST[rsa_aa]}" --timeout 0   # as a person reads it

# --- report ----------------------------------------------------------------------------------------------------------
say "Wall time of each step"
{
  awk -F'\t' '{ printf "%8.1f s  %s\n", $2, $1 }' "$TIMINGS"
  echo "  inside HostEndToEndTest:"
  jq -r '.timings[] | "\(.seconds)\t\(.scenario): \(.step)"' "$RUN/report.json" | awk -F'\t' '{ printf "%10.2f s  %s\n", $1, $2 }'
} | tee "$RUN/timings.txt"
say "Refusals"
jq -r '.results.ecdsa_noaa_require_aa.refused_before_proving, .results.replay.same_request, .results.replay.other_request' "$RUN/report.json"
say "E2E PASSED (synthetic test data, test-mode registry: not a real verification)"
