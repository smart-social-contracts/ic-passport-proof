#!/usr/bin/env bash
# Download the toolchain pinned in TOOLCHAIN into a directory, checking every archive by SHA-256. Idempotent.
#   app/prover-native/install-toolchain.sh <dir>
# Result: <dir>/ndk (ANDROID_NDK_HOME) and <dir>/rust/bin (cargo and rustc, with the Android target).
# Needs about 4 GB. CI uses it; a machine that already has this NDK and Rust only needs env.sh to find them.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/TOOLCHAIN"
DEST="${1:?usage: install-toolchain.sh <dir>}"
mkdir -p "$DEST/dl"
DEST="$(cd "$DEST" && pwd)"

download() { # url sha256 file
  [ -f "$DEST/dl/$3" ] || curl -fsSL --retry 3 -o "$DEST/dl/$3" "$1"
  echo "$2  $DEST/dl/$3" | sha256sum -c - >/dev/null || { echo "checksum mismatch: $3" >&2; rm -f "$DEST/dl/$3"; exit 1; }
}

if [ ! -f "$DEST/ndk/source.properties" ]; then
  download "$NDK_URL" "$NDK_SHA256" ndk.zip
  unzip -q "$DEST/dl/ndk.zip" -d "$DEST/dl/ndk-unpacked"
  mv "$DEST"/dl/ndk-unpacked/android-ndk-* "$DEST/ndk"
  rm -rf "$DEST/dl/ndk-unpacked" "$DEST/dl/ndk.zip"
fi

if [ ! -x "$DEST/rust/bin/cargo" ]; then
  download "$RUST_URL" "$RUST_SHA256" rust.tar.xz
  download "$RUST_STD_ANDROID_URL" "$RUST_STD_ANDROID_SHA256" rust-std-android.tar.xz
  for archive in rust rust-std-android; do
    mkdir -p "$DEST/dl/$archive"
    tar -xJf "$DEST/dl/$archive.tar.xz" -C "$DEST/dl/$archive" --strip-components=1
  done
  "$DEST/dl/rust/install.sh" --prefix="$DEST/rust" --disable-ldconfig \
    --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu >/dev/null
  "$DEST/dl/rust-std-android/install.sh" --prefix="$DEST/rust" --disable-ldconfig >/dev/null
  rm -rf "$DEST/dl/rust" "$DEST/dl/rust-std-android" "$DEST"/dl/rust*.tar.xz
fi
echo "toolchain ready in $DEST: NDK $NDK_VERSION, Rust $RUST_VERSION"
