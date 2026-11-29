#!/usr/bin/env bash
# Run a command with third-party build code (Gradle, AGP, plugins, downloaded tools) fenced off from this laptop's secrets.
# Derived from the bwrap sandbox used for the phase-0 build of a third-party app (BRIEF.md section 3).
# Visible: system dirs read-only; this repository checkout and the build folder B read-write; the JDK and the
#          Android SDK read-only.
# Hidden:  the rest of /home (ssh keys, gh token, identities, ~/.config), /run (ssh/gpg agents, pcscd), /tmp, devices.
#   tools/sandbox.sh tools/build.sh testDebugUnitTest
# Environment: B (build folder), TOOLS (JDK and SDK), GRADLE (Gradle distribution).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"           # app/
repo="$(cd "$here/.." && pwd)"                    # repository checkout
B="${B:-/home/user/dev/ic-passport-proof-build/app}"
TOOLS="${TOOLS:-/home/user/dev/zkpassport-build/tools}"
GRADLE="${GRADLE:-$B/tools/gradle}"
mkdir -p "$B/home"
# GRADLE_RO_DEP_CACHE: another build folder's Gradle caches, read-only (Gradle's read-only dependency cache), so a second
# build folder need not download every dependency again. Dependency verification still checks every file.
RO_CACHE=()
if [ -n "${GRADLE_RO_DEP_CACHE:-}" ]; then
  RO_CACHE=(--ro-bind "$GRADLE_RO_DEP_CACHE" "$GRADLE_RO_DEP_CACHE" --setenv GRADLE_RO_DEP_CACHE "$GRADLE_RO_DEP_CACHE")
fi
exec bwrap \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run --ro-bind /run/systemd/resolve /run/systemd/resolve \
  --tmpfs /home \
  --bind "$B" "$B" --bind "$repo" "$repo" \
  --ro-bind "$TOOLS/jdk17" "$TOOLS/jdk17" --ro-bind "$TOOLS/android-sdk" "$TOOLS/android-sdk" --ro-bind "$GRADLE" "$GRADLE" \
  --unshare-all --share-net --hostname ipp-build --die-with-parent --new-session \
  --clearenv \
  --setenv HOME "$B/home" --setenv USER builder --setenv TERM dumb --setenv LANG C.UTF-8 \
  --setenv GRADLE_USER_HOME "$B/home/.gradle" \
  --setenv JDK_HOME "$TOOLS/jdk17" --setenv SDK_HOME "$TOOLS/android-sdk" --setenv GRADLE_HOME "$GRADLE" \
  "${RO_CACHE[@]}" \
  --chdir "$here" \
  bash -c '. tools/env.sh && exec "$@"' sandbox "$@"
