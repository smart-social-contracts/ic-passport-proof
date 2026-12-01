# shellcheck shell=bash
# Sourced by deploy-test-registry and answer: the repository, the build folder and what the scripts need in it.
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# A local gateway, as canisters/sandbox.sh can reach it: it opens that one port of this machine to the sandbox.
valid_network() { [[ "$1" =~ ^http://(127\.0\.0\.1|localhost):[0-9]+/?$ ]]; }

# The build folder as an absolute path: --build, else $IPP_BUILD, else a folder of its own.
build_dir() {
  local dir="${1:-${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/local-demo}}"
  mkdir -p "$dir"
  (cd "$dir" && pwd)
}

# What a script needs, fetched or built only if it is missing (the first time takes minutes): dfx, nargo and bb with
# the pinned SRS, and PocketIC (the test's local IC) (canisters/scripts/fetch-tools.sh), and with $2 = wasm the registry canister (canisters/scripts/build.sh).
ensure_build() {
  local build="$1" with_wasm="${2:-}"
  if [ ! -x "$build/home/bin/dfx" ] || [ ! -x "$build/home/bin/nargo" ] || [ ! -x "$build/home/bin/bb" ] || [ ! -x "$build/home/bin/pocket-ic" ]; then
    echo "fetching the pinned tools into $build (once)" >&2
    IPP_BUILD="$build" IPP_WITH_DFX=1 "$R/canisters/sandbox.sh" bash scripts/fetch-tools.sh >&2
  fi
  if [ "$with_wasm" = wasm ] && [ ! -f "$build/wasm/ipp_registry.wasm" ]; then
    echo "building the registry canister into $build (once)" >&2
    IPP_BUILD="$build" "$R/canisters/sandbox.sh" bash scripts/build.sh >&2
  fi
}
