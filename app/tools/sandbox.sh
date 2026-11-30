#!/usr/bin/env bash
# Run a command with third-party build code (Gradle, AGP, plugins, downloaded tools) fenced off from this laptop's secrets.
# Derived from the bwrap sandbox used for the phase-0 build of a third-party app (BRIEF.md section 3).
# Visible: system dirs read-only; this repository checkout and the build folder B read-write; the JDK and the
#          Android SDK read-only.
# Hidden:  the rest of /home (ssh keys, gh token, identities, ~/.config), /run (ssh/gpg agents, pcscd), /tmp, devices,
#          and this machine's network: the sandbox has an empty one of its own (no abstract unix sockets: X11, the session bus).
# Network: only through the allow-listing proxy of tools/sandbox-net (hosts/app.txt: Maven Central, Google's Maven, GitHub,
#          Aztec's CRS). The JVMs get it from JAVA_TOOL_OPTIONS (so every JVM says "Picked up JAVA_TOOL_OPTIONS" once).
#   tools/sandbox.sh tools/build.sh testDebugUnitTest
# Environment: B (build folder), TOOLS (JDK and SDK), GRADLE (Gradle distribution).
# ANDROID_USER_HOME keeps AGP's debug signing key in B/home/.android: Java takes ~ from the account, not from $HOME,
# so the key would otherwise land in the throwaway /home and every debug build would need an uninstall to update.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"           # app/
repo="$(cd "$here/.." && pwd)"                    # repository checkout
B="${B:-/home/user/dev/ic-passport-proof-build/app}"
TOOLS="${TOOLS:-/home/user/dev/zkpassport-build/tools}"
GRADLE="${GRADLE:-$B/tools/gradle}"
mkdir -p "$B/home"
. "$repo/tools/sandbox-net/net.sh"
net_start app
# The JVMs (Gradle's, and those it starts) take their proxy from here. A file in $GRADLE_USER_HOME would be a path that
# sandboxed code can write, which this script, on the host, must not open.
java_proxy="-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=$NET_PORT -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=$NET_PORT"
exec bwrap \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run \
  --tmpfs /home \
  --bind "$B" "$B" --bind "$repo" "$repo" \
  --ro-bind "$TOOLS/jdk17" "$TOOLS/jdk17" --ro-bind "$TOOLS/android-sdk" "$TOOLS/android-sdk" --ro-bind "$GRADLE" "$GRADLE" \
  --unshare-all --hostname ipp-build --die-with-parent --new-session \
  --clearenv \
  "${NET_BWRAP[@]}" \
  --setenv HOME "$B/home" --setenv USER builder --setenv TERM dumb --setenv LANG C.UTF-8 \
  --setenv GRADLE_USER_HOME "$B/home/.gradle" --setenv JAVA_TOOL_OPTIONS "$java_proxy" \
  --setenv ANDROID_USER_HOME "$B/home/.android" \
  --setenv JDK_HOME "$TOOLS/jdk17" --setenv SDK_HOME "$TOOLS/android-sdk" --setenv GRADLE_HOME "$GRADLE" \
  --chdir "$here" \
  "${NET_INIT[@]}" bash -c '. tools/env.sh && exec "$@"' sandbox "$@"
