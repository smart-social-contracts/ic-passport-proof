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
#              run packages' code and do not need it; a shared network namespace would also give that code the host's
#              abstract unix sockets (X11, dbus).
# In CI (CI=true) the runner is already a throwaway machine, so this runs the command directly.
set -euo pipefail
S="$(cd "$(dirname "$0")" && pwd)"                 # sdk/
R="$(cd "$S/.." && pwd)"                          # repository checkout
net=()
if [ "${1:-}" = "--net" ]; then
  net=(--share-net --ro-bind /run/systemd/resolve /run/systemd/resolve)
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
  --unshare-all "${net[@]}" --hostname ipp-sdk --die-with-parent --new-session \
  --clearenv \
  --setenv HOME "$B/home" --setenv USER builder --setenv LANG C.UTF-8 --setenv TERM dumb \
  --setenv PATH "$NODE_HOME/bin:/usr/bin:/bin" \
  --setenv IPP_SDK_BUILD "$B" \
  ${IPP_LOCAL_JSON:+--setenv IPP_LOCAL_JSON "$IPP_LOCAL_JSON"} \
  ${IPP_SDK_IDENTITY:+--setenv IPP_SDK_IDENTITY "$IPP_SDK_IDENTITY"} \
  ${CHROME:+--setenv CHROME "$CHROME"} \
  --chdir "$workdir" \
  "$@"
