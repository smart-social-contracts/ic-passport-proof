#!/usr/bin/env bash
# Run a command with third-party code (Barretenberg, the Noir crates, cargo and what they download) fenced off
# from this machine's secrets. Based on spikes/canister-verify/sandbox.sh (BRIEF.md section 3).
# Visible: system dirs, this repository, the Android SDK/NDK, a JDK and the Rust toolchain read-only; the build
#          folder B read-write.
# Hidden:  the rest of /home (ssh keys, gh token, identities, ~/.config), /run (ssh/gpg agents, pcscd), /tmp, devices,
#          and this machine's network: the sandbox has an empty one of its own (no abstract unix sockets: X11, the session bus).
# Network: only through the allow-listing proxy of tools/sandbox-net (hosts/prover-native.txt: GitHub, crates, Aztec's CRS).
#   B=/path/to/build-dir app/prover-native/sandbox.sh <command...>
# Environment: B (build folder), ANDROID_SDK (holds ndk/<version>), JDK_HOME, SANDBOX_USER_HOME (holds .rustup and .cargo/bin),
#              RUSTUP_TOOLCHAIN (the rustup toolchain that is the Rust of TOOLCHAIN with the Android target).
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO/app/prover-native/TOOLCHAIN"
B="${B:-$HOME/dev/ic-passport-proof-build/prover}"
U="${SANDBOX_USER_HOME:-$HOME}"
ANDROID_SDK="${ANDROID_SDK:-$HOME/dev/zkpassport-build/tools/android-sdk}"
JDK_HOME="${JDK_HOME:-$HOME/dev/zkpassport-build/tools/jdk17}"
mkdir -p "$B/home/bin"
. "$REPO/tools/sandbox-net/net.sh"
net_start prover-native
exec bwrap \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run \
  --tmpfs /home \
  --bind "$B" "$B" --ro-bind "$REPO" "$REPO" \
  --ro-bind "$ANDROID_SDK" "$ANDROID_SDK" --ro-bind "$JDK_HOME" "$JDK_HOME" \
  --ro-bind "$U/.rustup" "$U/.rustup" --ro-bind "$U/.cargo/bin" "$U/.cargo/bin" \
  --unshare-all --hostname ipp-build --die-with-parent --new-session \
  --clearenv \
  "${NET_BWRAP[@]}" \
  --setenv HOME "$B/home" --setenv USER builder --setenv LANG C.UTF-8 --setenv TERM dumb \
  --setenv PATH "$B/home/bin:$U/.cargo/bin:$JDK_HOME/bin:/usr/bin:/bin" \
  --setenv RUSTUP_HOME "$U/.rustup" --setenv CARGO_HOME "$B/home/.cargo" \
  --setenv RUSTUP_TOOLCHAIN "${RUSTUP_TOOLCHAIN:-stable}" \
  --setenv ANDROID_NDK_HOME "$ANDROID_SDK/ndk/$NDK_VERSION" \
  --setenv IPP_NATIVE_SOURCES "$B/sources" --setenv CARGO_TARGET_DIR "$B/target" \
  --setenv CI 1 \
  --setenv B "$B" \
  --chdir "$REPO" \
  "${NET_INIT[@]}" "$@"
