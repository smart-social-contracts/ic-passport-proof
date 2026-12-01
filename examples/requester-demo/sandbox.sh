#!/usr/bin/env bash
# Run the requester demo (the server, its stand-in phone, its tests) fenced off from this machine's secrets (BRIEF.md
# section 3). Derived from sdk/sandbox.sh and canisters/sandbox.sh: Node with the SDK's packages, and for the stand-in
# phone nargo, bb and Python.
#   Visible:   system dirs read-only; the repository read-only, except circuits/ (prove-request writes circuits/target
#              and Prover.toml files, both ignored by git); the build folder $IPP_BUILD read-write; the Node
#              installation read-only; $CHROME_HOME (a browser installation) read-only, if you name one.
#   Hidden:    the rest of /home (ssh keys, gh token, identities, ~/.config), /run (ssh/gpg agents, pcscd), /tmp, and the
#              host's network: the sandbox has its own, with no route out.
#   Network:   none to the internet. IPP_LOCAL_PORT, the gateway of the local IC (canisters/scripts/deploy-local.sh), is
#              reached on this machine's 127.0.0.1, and DEMO_PORT, where the server listens, is published on it.
#   IPP_BUILD=/path/to/build-dir IPP_LOCAL_PORT=4960 DEMO_PORT=4961 examples/requester-demo/sandbox.sh <command...>
# In CI (CI=true) the runner is already a throwaway machine, so this runs the command directly.
set -euo pipefail
S="$(cd "$(dirname "$0")" && pwd)"                 # examples/requester-demo/
R="$(cd "$S/../.." && pwd)"                        # repository checkout
B="${IPP_BUILD:?set IPP_BUILD to the build folder (see README.md)}"
if [ "${CI:-}" = "true" ] || [ "${IPP_NO_SANDBOX:-}" = "1" ]; then
  cd "$S" && exec "$@"
fi
NODE_HOME="${NODE_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")}"
mkdir -p "$B/home"
net=()
if [ -n "${IPP_LOCAL_PORT:-}" ]; then net+=(--reach "$IPP_LOCAL_PORT"); fi
if [ -n "${DEMO_PORT:-}" ]; then net+=(--publish "127.0.0.1:$DEMO_PORT"); fi
. "$R/tools/sandbox-net/net.sh"
net_start requester-demo "${net[@]}"
exec bwrap \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run \
  --tmpfs /home \
  --bind "$B" "$B" --ro-bind "$R" "$R" --bind "$R/circuits" "$R/circuits" \
  --ro-bind "$NODE_HOME" "$NODE_HOME" \
  ${CHROME_HOME:+--ro-bind "$CHROME_HOME" "$CHROME_HOME"} \
  --unshare-all --hostname ipp-demo --die-with-parent --new-session \
  --clearenv \
  "${NET_BWRAP[@]}" \
  --setenv HOME "$B/home" --setenv USER builder --setenv LANG C.UTF-8 --setenv TERM dumb \
  --setenv PATH "$NODE_HOME/bin:$B/home/bin:/usr/bin:/bin" \
  --setenv IPP_BUILD "$B" \
  ${IPP_LOCAL_PORT:+--setenv IPP_LOCAL_PORT "$IPP_LOCAL_PORT"} \
  ${DEMO_PORT:+--setenv DEMO_PORT "$DEMO_PORT"} \
  ${DEMO_SCOPE:+--setenv DEMO_SCOPE "$DEMO_SCOPE"} \
  ${VALENCIA_URL:+--setenv VALENCIA_URL "$VALENCIA_URL"} \
  ${CHROME:+--setenv CHROME "$CHROME"} \
  --chdir "$S" \
  "${NET_INIT[@]}" "$@"
