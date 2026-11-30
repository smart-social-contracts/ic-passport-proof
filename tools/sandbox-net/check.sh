#!/usr/bin/env bash
# Try the network of a sandbox from inside it: it must not reach this machine's abstract unix sockets (X11, the session
# bus: the ones that are open now are found in /proc/net/unix), must have no route out, must have inherited no open
# descriptor, and, if it has a proxy, the proxy must tunnel to one host of its allow-list and refuse another. Nothing
# is sent to the sockets, and nothing to the hosts.
#   tools/sandbox-net/check.sh <allowed host, or - for a sandbox without a network> <sandbox command...>
#   tools/sandbox-net/check.sh github.com canisters/sandbox.sh
#   tools/sandbox-net/check.sh registry.npmjs.org sdk/sandbox.sh --net
#   tools/sandbox-net/check.sh - sdk/sandbox.sh
# The sandbox's own variables apply (IPP_BUILD, B, CSCA_BUILD, ...). Exit status 0 if every try came out as it should.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
allowed="${1:?usage: check.sh <allowed host, or -> <sandbox command...>}"
shift
abstract=()
while read -r name; do abstract+=(--abstract "$name"); done < <(grep -ohE '@/tmp/(\.X11-unix/X[0-9]+|dbus-[A-Za-z0-9]+)' /proc/net/unix | sort -u)
[ "${#abstract[@]}" -gt 0 ] || echo "check.sh: no X11 or dbus socket is open on this machine, so none is tried" >&2
host=()
if [ "$allowed" != - ]; then host=(--allowed "$allowed" --refused example.com); fi
# A descriptor of this machine's root folder, open on purpose: the sandbox must not get it (selftest.py looks).
exec 7</
# The script is given as text (-c): it needs no path that the sandbox shows.
exec "$@" /usr/bin/python3 -I -c "$(cat "$HERE/selftest.py")" "${abstract[@]}" "${host[@]}"
