#!/usr/bin/env bash
# Run a command with the laptop's secrets fenced off: pip, the tests and any run on downloaded lists.
# Visible: system dirs read-only, this tool's folder read-only, the build folder read-write.
# Hidden: the rest of /home (keys, tokens), /run (agents), /tmp, devices, and this machine's network: the sandbox has an
# empty one of its own (no abstract unix sockets: X11, the session bus).
# Network: only through the allow-listing proxy of tools/sandbox-net (hosts/csca-update.txt: PyPI, the four publishers
# of the master lists).
# Usage: tools/csca-update/sandbox.sh <command...>     First time: sandbox.sh python3 -m venv "$CSCA_BUILD/venv"
# The build folder defaults to the maintainer's laptop path; set CSCA_BUILD to use another one (it must exist).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
B="${CSCA_BUILD:-/home/user/dev/ic-passport-proof-build/csca}"
. "$HERE/../sandbox-net/net.sh"
net_start csca-update
exec bwrap \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run \
  --tmpfs /home \
  --ro-bind "$HERE" "$HERE" \
  --bind "$B" "$B" \
  --unshare-all --hostname csca-build --die-with-parent --new-session \
  --clearenv \
  "${NET_BWRAP[@]}" \
  --setenv HOME "$B/home" --setenv USER builder --setenv LANG C.UTF-8 --setenv TERM dumb \
  --setenv PYTHONDONTWRITEBYTECODE 1 \
  --setenv PATH "$B/venv/bin:/usr/bin:/bin" \
  --chdir "$B" \
  "${NET_INIT[@]}" "$@"
