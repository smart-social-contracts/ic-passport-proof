#!/usr/bin/env bash
# The requester demo: a local IC with the registry in test mode, the page "València" and a stand-in phone (README.md).
#   examples/requester-demo/demo.sh start      the IC, the deploy, the server; prints the two URLs
#   examples/requester-demo/demo.sh answer     the stand-in phone answers the page's open request (same as the curl line)
#   examples/requester-demo/demo.sh status | stop | restart | test
# Everything third-party runs in the repository's sandboxes (BRIEF.md section 3): the IC in canisters/sandbox.sh, npm
# in sdk/sandbox.sh, the server and the prover in examples/requester-demo/sandbox.sh.
# Settings (environment): IPP_BUILD (build folder, default ~/dev/ic-passport-proof-build/requester-demo),
# IPP_LOCAL_PORT (the IC's gateway, default 4960), DEMO_PORT (the server, default: any free port), VALENCIA_URL (where the
# page goes once verified), DEMO_SCOPE (the scope of the request: a made-up passport counts once per scope).
# noclobber: the sandboxes can write to the build folder, and a link planted there must not make this script write elsewhere.
set -euo pipefail -C
D="$(cd "$(dirname "$0")" && pwd)"
R="$(cd "$D/../.." && pwd)"
export IPP_BUILD="${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/requester-demo}"
B="$IPP_BUILD"
IC_PORT="${IPP_LOCAL_PORT:-4960}"
RUN="$B/run"

port_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
free_port() { python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
# A pid of ours that is still alive: the file holds the sandbox's bwrap, which ends with everything inside it.
alive() { [ -f "$RUN/$1.pid" ] && grep -q bwrap "/proc/$(cat "$RUN/$1.pid")/cmdline" 2>/dev/null; }
# <pid file> <log> <command...>: runs it in the background, in a session of its own, and records its pid. It must outlive
# this script: the sandboxes end with their parent (bwrap --die-with-parent), so setsid --fork hands it to init.
spawn() {
  local pidfile="$1" log="$2"
  shift 2
  rm -f "$pidfile" "$log"
  setsid --fork sh -c 'echo $$ >"$0"; exec "$@"' "$pidfile" "$@" </dev/null >"$log" 2>&1
  for _ in $(seq 50); do
    if [ -s "$pidfile" ]; then return; fi
    sleep 0.1
  done
}
stop_one() {
  if alive "$1"; then
    local pid
    pid="$(cat "$RUN/$1.pid")"
    kill "$pid"
    for _ in $(seq 100); do
      if ! kill -0 "$pid" 2>/dev/null; then break; fi
      sleep 0.1
    done
  fi
  rm -f "$RUN/$1.pid"
}
wait_for() { # <what> <seconds> <command...>
  local what="$1" seconds="$2"
  shift 2
  for _ in $(seq "$seconds"); do
    if "$@" 2>/dev/null; then return 0; fi
    sleep 1
  done
  echo "demo.sh: $what did not come up in $seconds s; see the logs in $B" >&2
  exit 1
}

# What a first start needs, each only if it is missing: the tools, the wasm and the deploy program (canisters/), the SDK
# built, the requester's key. The first two take minutes.
prepare() {
  mkdir -p "$B" "$RUN"
  if [ ! -x "$B/home/bin/pocket-ic" ] || [ ! -x "$B/home/bin/nargo" ] || [ ! -x "$B/home/bin/bb" ]; then
    "$R/canisters/sandbox.sh" bash scripts/fetch-tools.sh
  fi
  if [ ! -f "$B/wasm/ipp_registry.wasm" ]; then
    "$R/canisters/sandbox.sh" bash scripts/build.sh
  fi
  if [ ! -x "$B/target/debug/deploy_local" ]; then
    CARGO_TARGET_DIR="$B/target" "$R/canisters/sandbox.sh" cargo build -q --locked -p ipp_pocketic_tests --bin deploy_local
  fi
  if [ ! -f "$R/sdk/js/dist/src/index.js" ]; then
    (cd "$R/sdk/js" && ../sandbox.sh --net npm ci --ignore-scripts && ../sandbox.sh npm run build)
  fi
  # The demo runs on the packages the SDK installed (one copy of @icp-sdk/core, shared with the SDK's own code).
  ln -sfn ../../sdk/js/node_modules "$D/node_modules"
  if [ ! -f "$B/requester/requester.pem" ]; then
    mkdir -p "$B/requester"
    openssl genpkey -algorithm ed25519 -out "$B/requester/requester.pem"
    chmod 600 "$B/requester/requester.pem"
  fi
}

requester_principal() {
  IPP_SDK_BUILD="$B" "$R/sdk/sandbox.sh" node "$D/requester-principal.mjs" "$B/requester/requester.pem"
}

# <port> <log> <pid file>: the registry in test mode at that port, with the demo's requester allowed.
start_ic() {
  # The proxy that publishes a sandbox's port lets go of it a moment after the sandbox ends: a restart waits for that.
  for _ in $(seq 50); do
    if ! port_busy "$1"; then break; fi
    sleep 0.1
  done
  if port_busy "$1"; then
    echo "demo.sh: port $1 is taken by a process that is not this demo's; nothing was started." >&2
    exit 1
  fi
  rm -f "$B/deploy-local/canisters.json"
  IPP_REQUESTERS="$(requester_principal)" IPP_LOCAL_PORT="$1" IPP_LOCAL_FOREVER=1 \
    spawn "$3" "$2" "$R/canisters/sandbox.sh" bash scripts/deploy-local.sh
  wait_for "the local IC on port $1" 300 test -f "$B/deploy-local/canisters.json"
  wait_for "the gateway on port $1" 30 curl -sf "http://127.0.0.1:$1/api/v2/status" -o /dev/null
}

start() {
  if alive ic && alive server; then
    echo "demo.sh: already running."
    status
    return
  fi
  stop_one server # what is left of an earlier start (one of the two, or an IC that has no server)
  stop_one ic
  prepare
  echo "Local IC on port $IC_PORT (log: $B/deploy-local.log)"
  start_ic "$IC_PORT" "$B/deploy-local.log" "$RUN/ic.pid"
  local port
  port="${DEMO_PORT:-$(free_port)}"
  rm -f "$RUN/server.port"
  echo "$port" >"$RUN/server.port"
  IPP_LOCAL_PORT="$IC_PORT" DEMO_PORT="$port" spawn "$RUN/server.pid" "$B/server.log" "$D/sandbox.sh" node server.mjs
  wait_for "the server on port $port" 30 curl -sf "http://127.0.0.1:$port/" -o /dev/null
  status
}

status() {
  if ! alive ic || ! alive server; then
    echo "demo.sh: not running: the local IC is $(alive ic && echo up || echo down), the server is $(alive server && echo up || echo down) (start: $0 start)"
    return 1
  fi
  local port
  port="$(cat "$RUN/server.port")"
  echo "Local IC (registry in test mode): http://127.0.0.1:$IC_PORT/"
  echo "Page:                             http://127.0.0.1:$port/"
  echo "Phone stand-in:  curl -X POST http://127.0.0.1:$port/demo/answer"
  echo "Stop:            $0 stop"
}

answer() {
  alive server || { echo "demo.sh: the demo is not running (start it with: $0 start)" >&2; exit 1; }
  curl -sS --fail-with-body -X POST "http://127.0.0.1:$(cat "$RUN/server.port")/demo/answer${1:+?profile=$1}"
  echo
}

# The end-to-end test, against a local IC of its own on another port (IPP_TEST_PORT) that goes away with it.
test_e2e() {
  prepare
  local port="${IPP_TEST_PORT:-4962}"
  trap 'stop_one test-ic' EXIT
  start_ic "$port" "$B/test-ic.log" "$RUN/test-ic.pid"
  IPP_LOCAL_PORT="$port" "$D/sandbox.sh" node --test --test-timeout=300000 "$D/test/e2e.test.mjs"
}

case "${1:-}" in
  start) rm -f "$B/start.log"; start 2>&1 | tee -a "$B/start.log" ;;
  stop) stop_one server; stop_one ic; rm -f "$RUN/server.port" ;;
  restart) stop_one server; stop_one ic; start ;;  # a new IC: the made-up passports have not answered yet
  status) status ;;
  answer) answer "${2:-}" ;;
  test) test_e2e ;;
  *) sed -n '2,5p' "$0" >&2; exit 2 ;;
esac
