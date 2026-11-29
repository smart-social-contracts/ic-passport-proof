# The build container for release builds (BRIEF R11): build/build-release.sh runs in it, and so does anyone who
# rebuilds a release (docs/REBUILDING.md).
#
# What pins it:
#  - the base image, by digest;
#  - every Debian package, by the snapshot.debian.org archive of the day the base image was made;
#  - every other tool, by the sha256 that the repository's own toolchain files carry. This file calls those
#    scripts instead of repeating their versions, so a pin lives in one place and CI builds the same toolchain as
#    the pull-request builds: app/tools/fetch-toolchain.sh (JDK, Gradle, Android SDK, NDK, CMake),
#    app/prover-native/install-toolchain.sh (Rust) and circuits/install-toolchain.sh (nargo, bb).
# There is no Node here: the app is native Kotlin.
#
# The image is not pushed anywhere. It is built from this file, by CI and by whoever rebuilds, so it is itself part of
# what is reviewed: anything it installs is named here. Build it from the repository root:
#   docker build --file build/Dockerfile --tag ipp-build .

# Debian 13 (trixie), debian:trixie-slim as of 23 Nov 2026 (the image's own date).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# apt takes the packages of 23 Nov 2026, the day the base image was made. The archive's signature has "expired" by the
# time anyone reads this, hence Check-Valid-Until.
RUN sed -i \
      -e 's|http://deb.debian.org/debian-security|http://snapshot.debian.org/archive/debian-security/20261123T000000Z|' \
      -e 's|http://deb.debian.org/debian$|http://snapshot.debian.org/archive/debian/20261123T000000Z/|' \
      /etc/apt/sources.list.d/debian.sources \
 && [ "$(grep -c '^URIs: http://snapshot.debian.org/' /etc/apt/sources.list.d/debian.sources)" = 2 ] \
 && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/20snapshot

# gcc and libc6-dev: Rust links its build scripts for the build machine. libfreetype6 and libfontconfig1: Android's
# resource tools load them. apksigcopier and diffoscope: the checks of R10 (docs/REBUILDING.md).
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
      apksigcopier ca-certificates curl diffoscope-minimal gcc git libc6-dev libfontconfig1 libfreetype6 python3 tzdata unzip xz-utils \
 && rm -rf /var/lib/apt/lists/*

# The Android toolchain, one layer per download so that the archives do not stay in the image.
COPY app/tools/fetch-toolchain.sh /pins/app/tools/fetch-toolchain.sh
RUN /pins/app/tools/fetch-toolchain.sh /opt/toolchain jdk gradle && rm -rf /opt/toolchain/dl
RUN /pins/app/tools/fetch-toolchain.sh /opt/toolchain sdk cmake && rm -rf /opt/toolchain/dl
RUN /pins/app/tools/fetch-toolchain.sh /opt/toolchain ndk && rm -rf /opt/toolchain/dl

# Rust for the prover. install-toolchain.sh would download the NDK a second time; the one of the Android toolchain
# (the same version and sha256, both files pin it) is linked in its place.
COPY app/prover-native/TOOLCHAIN app/prover-native/install-toolchain.sh /pins/app/prover-native/
RUN . /pins/app/prover-native/TOOLCHAIN \
 && mkdir -p /opt/prover-toolchain \
 && ln -s "/opt/toolchain/android-sdk/ndk/$NDK_VERSION" /opt/prover-toolchain/ndk \
 && /pins/app/prover-native/install-toolchain.sh /opt/prover-toolchain \
 && rm -rf /opt/prover-toolchain/dl

# nargo and bb, for the circuits.
COPY circuits/TOOLCHAIN circuits/install-toolchain.sh /pins/circuits/
RUN /pins/circuits/install-toolchain.sh /opt/noir

# Where the build runs and writes (any user may use them: the container is run with the caller's user id), and the tools
# the scripts of build/ call by name: java and keytool, apksigner, zipalign and aapt2.
RUN mkdir -m 1777 /build /out
ENV JAVA_HOME=/opt/toolchain/jdk17
ENV PATH=/opt/toolchain/jdk17/bin:/opt/toolchain/android-sdk/build-tools/35.0.0:/usr/local/bin:/usr/bin:/bin
WORKDIR /build

# What was installed, for the log.
RUN java -version 2>&1 | head -n 1 \
 && /opt/toolchain/gradle/bin/gradle --version | grep -E '^Gradle' \
 && aapt2 version \
 && /opt/prover-toolchain/rust/bin/rustc --version \
 && /opt/noir/nargo --version | head -n 1 \
 && /opt/noir/bb --version \
 && /opt/toolchain/android-sdk/cmake/3.22.1/bin/cmake --version | head -n 1 \
 && apksigcopier --version \
 && diffoscope --version
