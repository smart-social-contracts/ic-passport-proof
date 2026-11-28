#!/usr/bin/env bash
# Run a command with the third-party code fenced off from this laptop's secrets.
# Copied from ~/dev/zkpassport-build/tools/sandbox.sh (28 Nov 2026) for the phase-0 proving spike.
# Changes from the original: B points at this spike's build dir, --chdir is B, the zkpassport-build
# tools (JDK/SDK/NDK) are bound read-only from their own location, and $B/tools (downloaded nargo,
# bb, circom, rapidsnark) is read-only. Everything else is unchanged.
# One opt-in addition: SANDBOX_USB=1 binds /dev/bus/usb, so adb (phone/run-on-phone.sh) can reach a
# phone from inside the sandbox; adb then keeps its key in $B/home/.android, not ~/.android.
# Visible: system dirs read-only, the build folder read-write, toolchains read-only.
# Hidden: the rest of /home (ssh keys, gh token, identities, ~/.config), /run (ssh/gpg agents, pcscd = YubiKey), /tmp, devices.
set -euo pipefail
B=/home/user/dev/ic-passport-proof-build/prove
ZT=/home/user/dev/zkpassport-build/tools
U=/home/user
NODE=$U/.nvm/versions/node/v22.16.0
USB=()
if [ "${SANDBOX_USB:-0}" = 1 ] && [ -d /dev/bus/usb ]; then USB=(--dev-bind /dev/bus/usb /dev/bus/usb); fi
exec bwrap \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev "${USB[@]}" --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run --ro-bind /run/systemd/resolve /run/systemd/resolve \
  --tmpfs /home \
  --bind "$B" "$B" \
  --ro-bind "$B/tools" "$B/tools" \
  --ro-bind "$ZT" "$ZT" \
  --ro-bind "$NODE" "$NODE" \
  --ro-bind "$U/.rustup" "$U/.rustup" --ro-bind "$U/.cargo/bin" "$U/.cargo/bin" \
  --unshare-all --share-net --hostname zkp-build --die-with-parent --new-session \
  --clearenv \
  --setenv HOME "$B/home" --setenv USER builder --setenv LANG C.UTF-8 --setenv TERM dumb \
  --setenv PATH "$B/home/bin:$B/tools/bin:$ZT/jdk17/bin:$NODE/bin:$U/.cargo/bin:$ZT/android-sdk/platform-tools:/usr/bin:/bin" \
  --setenv JAVA_HOME "$ZT/jdk17" \
  --setenv ANDROID_HOME "$ZT/android-sdk" --setenv ANDROID_SDK_ROOT "$ZT/android-sdk" \
  --setenv ANDROID_NDK_HOME "$ZT/android-sdk/ndk/27.1.12297006" \
  --setenv RUSTUP_HOME "$U/.rustup" --setenv CARGO_HOME "$B/home/.cargo" \
  --setenv GRADLE_USER_HOME "$B/home/.gradle" --setenv npm_config_cache "$B/home/.npm" \
  --setenv CI 1 --setenv EXPO_NO_TELEMETRY 1 --setenv NEXT_TELEMETRY_DISABLED 1 \
  --chdir "$B" \
  "$@"
