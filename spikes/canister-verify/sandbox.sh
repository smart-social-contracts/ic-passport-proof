#!/usr/bin/env bash
# Run a command with third-party build code fenced off from this laptop's secrets.
# Derived from the bwrap sandbox used for the zkpassport/mobile-app build (BRIEF.md section 3).
# Visible: system dirs read-only; this spike folder and the build folder B read-write; Rust toolchain read-only.
# Hidden: the rest of /home (ssh keys, gh token, identities, ~/.config), /run (ssh/gpg agents, pcscd), /tmp, devices.
#   B=/path/to/build-dir ./sandbox.sh <command...>
set -euo pipefail
S="$(cd "$(dirname "$0")" && pwd)"
B="${B:-/home/user/dev/ic-passport-proof-build/canister}"
U="${SANDBOX_USER_HOME:-$HOME}"
mkdir -p "$B/home"
exec bwrap \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run --ro-bind /run/systemd/resolve /run/systemd/resolve \
  --tmpfs /home \
  --bind "$B" "$B" --bind "$S" "$S" \
  --ro-bind "$U/.rustup" "$U/.rustup" --ro-bind "$U/.cargo/bin" "$U/.cargo/bin" \
  --unshare-all --share-net --hostname ipp-build --die-with-parent --new-session \
  --clearenv \
  --setenv HOME "$B/home" --setenv USER builder --setenv LANG C.UTF-8 --setenv TERM dumb \
  --setenv PATH "$B/home/bin:$B/venv/bin:$U/.cargo/bin:/usr/bin:/bin" \
  --setenv RUSTUP_HOME "$U/.rustup" --setenv CARGO_HOME "$B/home/.cargo" \
  --setenv CARGO_TARGET_DIR "$B/target" --setenv CI 1 \
  --chdir "$S" \
  "$@"
