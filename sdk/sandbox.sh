#!/usr/bin/env bash
# Run npm and any third-party JavaScript (packages, their install scripts, the test tools) fenced off from this
# machine's secrets (BRIEF.md section 3). Derived from app/tools/sandbox.sh and canisters/sandbox.sh.
#   Visible:   system dirs read-only; the repository read-only, except sdk/ (node_modules and build output are there,
#              both ignored by git); the build folder $B read-write; the Node.js installation read-only;
#              $IPP_LOCAL_JSON (a local IC's canisters.json), $CHROME_HOME (a browser installation), read-only.
#              $IPP_SDK_IDENTITY, the integration test's requester key, is passed on; keep that file in $B.
#   Hidden:    the rest of /home (ssh keys, gh token, identities, ~/.config), /run (ssh/gpg agents, pcscd), /tmp.
#   Network:   shared (npm downloads pinned, hashed packages; the integration test calls a local IC).
#   sdk/sandbox.sh npm ci --ignore-scripts        (in sdk/js: the working directory is the one you start in)
# In CI (CI=true) the runner is already a throwaway machine, so this runs the command directly.
set -euo pipefail
S="$(cd "$(dirname "$0")" && pwd)"                 # sdk/
R="$(cd "$S/.." && pwd)"                          # repository checkout
if [ "${CI:-}" = "true" ] || [ "${IPP_NO_SANDBOX:-}" = "1" ]; then
  exec "$@"
fi
B="${IPP_SDK_BUILD:-$HOME/dev/ic-passport-proof-build/sdk}"
NODE_HOME="${NODE_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")}"
mkdir -p "$B/home"
workdir="$PWD"
case "$workdir" in "$S"|"$S"/*) ;; *) workdir="$S" ;; esac
exec bwrap \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run --ro-bind /run/systemd/resolve /run/systemd/resolve \
  --tmpfs /home \
  --bind "$B" "$B" --ro-bind "$R" "$R" --bind "$S" "$S" \
  --ro-bind "$NODE_HOME" "$NODE_HOME" \
  ${IPP_LOCAL_JSON:+--ro-bind "$IPP_LOCAL_JSON" "$IPP_LOCAL_JSON"} \
  ${CHROME_HOME:+--ro-bind "$CHROME_HOME" "$CHROME_HOME"} \
  --unshare-all --share-net --hostname ipp-sdk --die-with-parent --new-session \
  --clearenv \
  --setenv HOME "$B/home" --setenv USER builder --setenv LANG C.UTF-8 --setenv TERM dumb \
  --setenv PATH "$NODE_HOME/bin:/usr/bin:/bin" \
  --setenv IPP_SDK_BUILD "$B" \
  ${IPP_LOCAL_JSON:+--setenv IPP_LOCAL_JSON "$IPP_LOCAL_JSON"} \
  ${IPP_SDK_IDENTITY:+--setenv IPP_SDK_IDENTITY "$IPP_SDK_IDENTITY"} \
  ${CHROME:+--setenv CHROME "$CHROME"} \
  --chdir "$workdir" \
  "$@"
