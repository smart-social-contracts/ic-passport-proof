#!/usr/bin/env bash
# Download the pinned build toolchain into a directory and verify every archive by SHA-256.
# Runs no third-party build code, so it needs no sandbox. Idempotent.
#   tools/fetch-toolchain.sh <dir> [jdk] [gradle] [sdk] [ndk] [cmake]     (default: all five)
# Result: <dir>/jdk17, <dir>/gradle, <dir>/android-sdk (platform 35, build-tools 35.0.0, NDK 27.1.12297006, CMake 3.22.1)
# Google's sdkmanager is not used on purpose: it downloads an "Android CLI" that collects usage data.
set -euo pipefail

JDK_URL=https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.21.1%2B2/OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz
JDK_SHA256=0b0ac5eab6db6abaec68c9913bcddb31321e5da411c45073d520d9c125e6f7b4
GRADLE_URL=https://services.gradle.org/distributions/gradle-8.13-bin.zip
GRADLE_SHA256=20f1b1176237254a6fc204d8434196fa11a4cfb387567519c61556e8710aed78
SDK_BASE=https://dl.google.com/android/repository
PLATFORM_ZIP=platform-35_r02.zip
PLATFORM_SHA256=0988cacad01b38a18a47bac14a0695f246bc76c1b06c0eeb8eb0dc825ab0c8e0
BUILD_TOOLS_ZIP=build-tools_r35_linux.zip
BUILD_TOOLS_SHA256=bd3a4966912eb8b30ed0d00b0cda6b6543b949d5ffe00bea54c04c81e1561d88

NDK_ZIP=android-ndk-r27b-linux.zip
NDK_SHA256=33e16af1a6bbabe12cad54b2117085c07eab7e4fa67cdd831805f0e94fd826c1
CMAKE_ZIP=cmake-3.22.1-linux.zip
CMAKE_SHA256=9196644852a978012caf7a4067ba1898debf6cc204c3341562771e31080d6869

dir=${1:?usage: fetch-toolchain.sh <dir> [jdk] [gradle] [sdk] [ndk] [cmake]}
shift
parts=${*:-jdk gradle sdk ndk cmake}
mkdir -p "$dir/dl"
dir=$(cd "$dir" && pwd)

download() { # url sha256 file
  [ -f "$dir/dl/$3" ] || curl -fsSL --retry 3 --retry-delay 5 -o "$dir/dl/$3" "$1"
  echo "$2  $dir/dl/$3" | sha256sum -c - >/dev/null || { echo "checksum mismatch: $3" >&2; rm -f "$dir/dl/$3"; exit 1; }
}

for part in $parts; do
  case $part in
    jdk)
      [ -x "$dir/jdk17/bin/javac" ] && continue
      download "$JDK_URL" "$JDK_SHA256" jdk17.tar.gz
      mkdir -p "$dir/jdk17" && tar -xzf "$dir/dl/jdk17.tar.gz" -C "$dir/jdk17" --strip-components=1 ;;
    gradle)
      [ -x "$dir/gradle/bin/gradle" ] && continue
      download "$GRADLE_URL" "$GRADLE_SHA256" gradle.zip
      mkdir -p "$dir/gradle" && unzip -q "$dir/dl/gradle.zip" -d "$dir/dl/gradle-unpack" \
        && cp -a "$dir"/dl/gradle-unpack/gradle-*/. "$dir/gradle/" && rm -rf "$dir/dl/gradle-unpack" ;;
    sdk)
      sdk=$dir/android-sdk
      if [ ! -f "$sdk/platforms/android-35/android.jar" ]; then
        download "$SDK_BASE/$PLATFORM_ZIP" "$PLATFORM_SHA256" "$PLATFORM_ZIP"
        mkdir -p "$sdk/platforms" && unzip -q -o "$dir/dl/$PLATFORM_ZIP" -d "$sdk/platforms"
      fi
      if [ ! -x "$sdk/build-tools/35.0.0/aapt2" ]; then
        download "$SDK_BASE/$BUILD_TOOLS_ZIP" "$BUILD_TOOLS_SHA256" "$BUILD_TOOLS_ZIP"
        mkdir -p "$sdk/build-tools" && unzip -q -o "$dir/dl/$BUILD_TOOLS_ZIP" -d "$sdk/build-tools" \
          && rm -rf "$sdk/build-tools/35.0.0" && mv "$sdk/build-tools/android-15" "$sdk/build-tools/35.0.0"
      fi ;;
    ndk)
      sdk=$dir/android-sdk
      [ -f "$sdk/ndk/27.1.12297006/source.properties" ] && continue
      download "$SDK_BASE/$NDK_ZIP" "$NDK_SHA256" "$NDK_ZIP"
      mkdir -p "$sdk/ndk" && unzip -q -o "$dir/dl/$NDK_ZIP" -d "$sdk/ndk" \
        && rm -rf "$sdk/ndk/27.1.12297006" && mv "$sdk/ndk/android-ndk-r27b" "$sdk/ndk/27.1.12297006" ;;
    cmake)
      sdk=$dir/android-sdk
      [ -x "$sdk/cmake/3.22.1/bin/cmake" ] && continue
      download "$SDK_BASE/$CMAKE_ZIP" "$CMAKE_SHA256" "$CMAKE_ZIP"
      mkdir -p "$sdk/cmake/3.22.1" && unzip -q -o "$dir/dl/$CMAKE_ZIP" -d "$sdk/cmake/3.22.1" && chmod +x "$sdk"/cmake/3.22.1/bin/* ;;
    *) echo "unknown part: $part" >&2; exit 2 ;;
  esac
done
echo "toolchain ready in $dir"
