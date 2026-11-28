# Sourced by sandbox.sh and by CI. Points the build at the pinned toolchain. Starts no build.
# It does not pin TZ, LANG or umask: the output must not depend on them, and CI varies them to prove it (R11).
#   JDK_HOME, SDK_HOME, GRADLE_HOME  where the pinned toolchain lives (see fetch-toolchain.sh)
: "${JDK_HOME:?}" "${SDK_HOME:?}" "${GRADLE_HOME:?}"
export JAVA_HOME=$JDK_HOME
export ANDROID_HOME=$SDK_HOME ANDROID_SDK_ROOT=$SDK_HOME
export PATH=$JDK_HOME/bin:$GRADLE_HOME/bin:/usr/bin:/bin
export CI=1
