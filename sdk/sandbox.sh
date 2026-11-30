#!/usr/bin/env bash
# Run npm and any third-party JavaScript (packages, their install scripts, the test tools) fenced off from this
# machine's secrets (BRIEF.md section 3). Derived from app/tools/sandbox.sh and canisters/sandbox.sh.
#   sdk/sandbox.sh [--net] command...       (the working directory is the one you start in, if it is under sdk/)
#   Visible:   system dirs read-only; the repository read-only, except sdk/ (node_modules and build output are there,
#              both ignored by git) and, inside sdk/, read-only again: this script, package.json, package-lock.json,
#              .npmrc and scripts/, because what a package writes there would later run outside the sandbox
#              (IPP_SDK_EDIT_MANIFEST=1 lifts that, for a dependency update: run only `npm install --ignore-scripts`);
#              the build folder $B read-write; the Node.js installation read-only;
#              $IPP_LOCAL_JSON (a local IC's canisters.json), $CHROME_HOME (a browser installation), read-only.
#              $IPP_SDK_IDENTITY, the integration test's requester key, is passed on; keep that file in $B.
#   Hidden:    the rest of /home (ssh keys, gh token, identities, ~/.config), /run (ssh/gpg agents, pcscd), /tmp.
#   Network:   none (a loopback only, so the widget test's local server works) unless you pass --net: `npm ci` needs it
#              to download the pinned, hashed packages, and the integration test to reach a local IC. Build and test
#              run packages' code and do not need it. With --net the sandbox still has a network of its own, empty: the
#              host's abstract unix sockets (X11, dbus) are not in it. What it reaches, it reaches through the
#              allow-listing proxy of tools/sandbox-net (hosts/sdk.txt: the npm registry) and, for the integration test,
#              the port IPP_LOCAL_PORT of the local IC's gateway, on this machine's 127.0.0.1.
# In CI (CI=true) the runner is already a throwaway machine, so this runs the command directly.
set -euo pipefail
S="$(cd "$(dirname "$0")" && pwd)"                 # sdk/
R="$(cd "$S/.." && pwd)"                          # repository checkout
with_net=0
if [ "${1:-}" = "--net" ]; then
  with_net=1
  shift
fi
if [ "${CI:-}" = "true" ] || [ "${IPP_NO_SANDBOX:-}" = "1" ]; then
  exec "$@"
fi
B="${IPP_SDK_BUILD:-$HOME/dev/ic-passport-proof-build/sdk}"
NODE_HOME="${NODE_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")}"
mkdir -p "$B/home"
workdir="$PWD"
case "$workdir" in "$S"|"$S"/*) ;; *) workdir="$S" ;; esac
fixed=()
if [ "${IPP_SDK_EDIT_MANIFEST:-}" != "1" ]; then
  for path in sandbox.sh js/package.json js/package-lock.json js/.npmrc js/scripts widget/package.json; do
    fixed+=(--ro-bind "$S/$path" "$S/$path")
  done
fi
. "$R/tools/sandbox-net/net.sh"
if [ "$with_net" = 1 ]; then
  # The port is named by the caller (the one of deploy-local.sh's gateway), not read from IPP_LOCAL_JSON: the canisters
  # sandbox wrote that file, and code in it could have put any port of this machine there.
  reach=()
  if [ -n "${IPP_LOCAL_PORT:-}" ]; then reach=(--reach "$IPP_LOCAL_PORT"); fi
  net_start sdk "${reach[@]}"
else
  net_none
fi
exec bwrap \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run \
  --tmpfs /home \
  --bind "$B" "$B" --ro-bind "$R" "$R" --bind "$S" "$S" "${fixed[@]}" \
  --ro-bind "$NODE_HOME" "$NODE_HOME" \
  ${IPP_LOCAL_JSON:+--ro-bind "$IPP_LOCAL_JSON" "$IPP_LOCAL_JSON"} \
  ${CHROME_HOME:+--ro-bind "$CHROME_HOME" "$CHROME_HOME"} \
  --unshare-all --hostname ipp-sdk --die-with-parent --new-session \
  --clearenv \
  "${NET_BWRAP[@]}" \
  --setenv HOME "$B/home" --setenv USER builder --setenv LANG C.UTF-8 --setenv TERM dumb \
  --setenv PATH "$NODE_HOME/bin:/usr/bin:/bin" \
  --setenv IPP_SDK_BUILD "$B" \
  ${IPP_LOCAL_JSON:+--setenv IPP_LOCAL_JSON "$IPP_LOCAL_JSON"} \
  ${IPP_SDK_IDENTITY:+--setenv IPP_SDK_IDENTITY "$IPP_SDK_IDENTITY"} \
  ${CHROME:+--setenv CHROME "$CHROME"} \
  --chdir "$workdir" \
  "${NET_INIT[@]}" "$@"
