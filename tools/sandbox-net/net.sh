# shellcheck shell=bash disable=SC2034  # NET_BWRAP and NET_INIT are for the script that sources this
# Sourced by the sandbox scripts: the network of a sandbox that has none of its own (README.md in this folder).
#
#   net_start <allow-list> [--reach PORT]... [--publish [BIND:]PORT]...
#       Starts the proxy on this machine (it ends with the sandbox script's process) and sets two arrays:
#         NET_BWRAP  arguments for bwrap, to go after --clearenv and after the mounts they lie over: the folder of
#                    sockets (read-only; only its folder `publish`, for --publish, is writable), this folder, every
#                    sandbox.sh of the checkout and deploy-hardware-key.sh read-only (the proxy, its allow-lists and the
#                    scripts that start it run on this machine, so sandboxed code must not be able to change them),
#                    the proxy variables
#         NET_INIT   the command that starts the sandbox's side of the network and then runs what follows it
#       <allow-list> is a file of hosts/ here, without .txt. --reach lets the sandbox connect to a port on this
#       machine's 127.0.0.1, --publish opens a port on this machine that leads to the sandbox's own 127.0.0.1.
#   net_none
#       The same arrays, empty: a sandbox with no network at all.
#   Both close the descriptors this script has open, so call one of them last before `exec bwrap`: bwrap hands every
#   open descriptor on to the sandbox, where a directory of this machine, say, would be a way out.
#   The bwrap command line has `--unshare-all` (no --share-net), "${NET_BWRAP[@]}" and, before the command,
#   "${NET_INIT[@]}".
#
#   IPP_NET_DISCOVER=1  allows every host, to find what a new build needs; IPP_NET_LOG=<file> logs every decision.

NET_TOOLS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NET_ROOT="$(cd "$NET_TOOLS/../.." && pwd)"
NET_PORT=3128 # PROXY_PORT of sandbox_net.py
NET_PYTHON=/usr/bin/python3

# bash keeps its script on descriptor 255 (close-on-exec: it does not reach bwrap); every other one above 2 goes.
net_close_fds() {
  local fd
  for fd in /proc/self/fd/*; do
    fd="${fd##*/}"
    case "$fd" in 0 | 1 | 2 | 255) ;; *) eval "exec $fd>&-" 2>/dev/null || true ;; esac
  done
}

net_none() {
  NET_BWRAP=()
  NET_INIT=()
  net_close_fds
}

net_start() {
  local list="$NET_TOOLS/hosts/$1.txt" script dir pid mode url direct arg
  local publish=() scripts=()
  shift
  [ -f "$list" ] || { echo "net.sh: no allow-list $list" >&2; exit 1; }
  dir="$(mktemp -d)"
  mode=(--allow "$list")
  if [ "${IPP_NET_DISCOVER:-}" = 1 ]; then mode=(--discover); fi
  "$NET_PYTHON" -I "$NET_TOOLS/sandbox_net.py" proxy --dir "$dir" "${mode[@]}" ${IPP_NET_LOG:+--log "$IPP_NET_LOG"} "$@" \
    </dev/null >/dev/null &
  pid=$!
  for _ in $(seq 50); do
    if [ -e "$dir/ready" ] || ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.1
  done
  [ -e "$dir/ready" ] || { rm -rf "$dir"; echo "net.sh: the proxy did not start" >&2; exit 1; }

  for arg in "$@"; do
    if [ "$arg" = --publish ]; then publish=(--bind "$dir/publish" /run/ipp-net/publish); fi
  done
  # Every sandbox.sh, in the folders where they are, and the script that asks for a hardware key's PIN on this machine:
  # the sandboxes that bind the checkout read-write must not let sandboxed code rewrite what runs here later. (Where the
  # checkout is not visible this only shows these files.)
  for script in "$NET_ROOT"/*/sandbox.sh "$NET_ROOT"/*/*/sandbox.sh "$NET_ROOT"/canisters/scripts/deploy-hardware-key.sh; do
    if [ -f "$script" ]; then scripts+=(--ro-bind "$script" "$script"); fi
  done

  url="http://127.0.0.1:$NET_PORT"
  direct=127.0.0.1,localhost,::1 # what the tools reach without the proxy: the servers that tests start
  NET_BWRAP=(
    --ro-bind "$dir" /run/ipp-net "${publish[@]}"
    --ro-bind "$NET_TOOLS" "$NET_TOOLS" "${scripts[@]}"
    --setenv http_proxy "$url" --setenv https_proxy "$url" --setenv HTTP_PROXY "$url" --setenv HTTPS_PROXY "$url"
    --setenv no_proxy "$direct" --setenv NO_PROXY "$direct"
    --setenv CARGO_HTTP_PROXY "$url" --setenv npm_config_proxy "$url" --setenv npm_config_https_proxy "$url"
    --setenv PIP_PROXY "$url"
  )
  NET_INIT=("$NET_PYTHON" -I "$NET_TOOLS/sandbox_net.py" bridge --dir /run/ipp-net "$@" --)
  net_close_fds
}
