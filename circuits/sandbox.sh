#!/usr/bin/env bash
# Run a command with third-party code (nargo, bb, cargo, pip and anything they download) fenced off from
# this machine's secrets. Copied from spikes/canister-verify/sandbox.sh (BRIEF.md section 3).
# Visible: system dirs read-only; this repository and the build folder B read-write; Rust toolchain read-only.
# Hidden: the rest of /home (ssh keys, gh token, identities, ~/.config), /run (ssh/gpg agents, pcscd), /tmp, devices,
#   and this machine's network: the sandbox has an empty one of its own (no abstract unix sockets: X11, the session bus).
# Network: only through the allow-listing proxy of tools/sandbox-net (hosts/circuits.txt: GitHub, crates, pip, Aztec's CRS).
#   B=/path/to/build-dir circuits/sandbox.sh <command...>
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
B="${B:-$HOME/dev/ic-passport-proof-build/circuits}"
U="${SANDBOX_USER_HOME:-$HOME}"
mkdir -p "$B/home/bin"
. "$REPO/tools/sandbox-net/net.sh"
net_start circuits
RUST=()
if [ -d "$U/.rustup" ]; then
  RUST=(--ro-bind "$U/.rustup" "$U/.rustup" --ro-bind "$U/.cargo/bin" "$U/.cargo/bin")
fi
exec bwrap \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run \
  --tmpfs /home \
  --bind "$B" "$B" --bind "$REPO" "$REPO" \
  "${RUST[@]}" \
  --unshare-all --hostname ipp-build --die-with-parent --new-session \
  --clearenv \
  "${NET_BWRAP[@]}" \
  --setenv HOME "$B/home" --setenv USER builder --setenv LANG C.UTF-8 --setenv TERM dumb \
  --setenv PATH "$B/home/bin:$B/venv/bin:$U/.cargo/bin:/usr/bin:/bin" \
  --setenv RUSTUP_HOME "$U/.rustup" --setenv CARGO_HOME "$B/home/.cargo" \
  --setenv CARGO_TARGET_DIR "$B/target" --setenv CI 1 \
  --setenv B "$B" \
  --chdir "$REPO" \
  "${NET_INIT[@]}" "$@"
