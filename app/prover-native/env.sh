# Sourced by build.sh and test-host.sh. Points cargo and the cc crate at the pinned toolchain and sets the flags
# that keep the build path, the time and the machine out of the output. Starts no build.
#   ANDROID_NDK_HOME      the NDK of TOOLCHAIN
#   IPP_NATIVE_SOURCES    the directory fetch-sources.sh filled
#   cargo, rustc on PATH  the Rust of TOOLCHAIN, with the aarch64-linux-android target
: "${ANDROID_NDK_HOME:?}" "${IPP_NATIVE_SOURCES:?}"
PROVER_NATIVE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$PROVER_NATIVE/TOOLCHAIN"

grep -qx "Pkg.Revision = $NDK_VERSION" "$ANDROID_NDK_HOME/source.properties" \
  || { echo "env.sh: $ANDROID_NDK_HOME is not NDK $NDK_VERSION" >&2; return 1; }
[ "$(rustc --version | cut -d' ' -f2)" = "$RUST_VERSION" ] \
  || { echo "env.sh: rustc is not $RUST_VERSION" >&2; return 1; }

llvm="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PROVER_NATIVE/target}"
export SOURCE_DATE_EPOCH=1
# Flags from the environment would override the per-target ones below.
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS

# Paths that rustc would otherwise write into panic messages.
remap="--remap-path-prefix=$PROVER_NATIVE=/prover-native"
remap="$remap --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$CARGO_TARGET_DIR=/target"

# The phone: NDK clang compiles and links. No build id (it would be the only non-deterministic input left),
# and 16 KiB pages, which NDK r27 does not use by default and Android 15 devices can require.
export CC_aarch64_linux_android="$llvm/aarch64-linux-android$ANDROID_API-clang"
export CXX_aarch64_linux_android="$llvm/aarch64-linux-android$ANDROID_API-clang++"
export AR_aarch64_linux_android="$llvm/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="$remap -C link-arg=-Wl,--build-id=none -C link-arg=-Wl,-z,max-page-size=16384"

# The host tests: the same clang, with the C++ library of the machine's own gcc (libstdc++ 12 or newer).
export CC_x86_64_unknown_linux_gnu="$llvm/clang"
export CXX_x86_64_unknown_linux_gnu="$llvm/clang++"
export AR_x86_64_unknown_linux_gnu="$llvm/llvm-ar"
export CXXFLAGS_x86_64_unknown_linux_gnu="--gcc-install-dir=$(dirname "$(gcc -print-libgcc-file-name)") ${CXXFLAGS_x86_64_unknown_linux_gnu:-}"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$remap"
