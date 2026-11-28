#!/usr/bin/env bash
# Adapted from the zkpassport-build sandbox. Runs pip and the parsing scripts with the laptop's secrets fenced off.
# Visible: system dirs read-only, the scratch folder read-write. Hidden: the rest of /home, /run, /tmp, devices.
# Usage: spikes/coverage/sandbox.sh <command...>   (the repo is NOT mounted; copy scripts into $B/scripts first)
set -euo pipefail
B=/home/user/dev/ic-passport-proof-build/coverage
exec bwrap \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run --ro-bind /run/systemd/resolve /run/systemd/resolve \
  --tmpfs /home \
  --bind "$B" "$B" \
  --unshare-all --share-net --hostname cov-build --die-with-parent --new-session \
  --clearenv \
  --setenv HOME "$B/home" --setenv USER builder --setenv LANG C.UTF-8 --setenv TERM dumb \
  --setenv PATH "$B/venv/bin:$B/home/bin:/usr/bin:/bin" \
  --chdir "$B" \
  "$@"
