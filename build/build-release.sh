#!/usr/bin/env bash
# Build the unsigned release APK, and what goes with it, from a clean checkout. Runs inside the build container
# (build/Dockerfile), which holds the pinned toolchain; everything else is fetched here, each download checked
# against a hash in the repository. R10-R14.
#
#   docker run --rm --user "$(id -u):$(id -g)" -v <checkout>:/source:ro -v <work>:/build -v <out>:/out <image> \
#     /source/build/build-release.sh
#
# The checkout must be clean: what is built is `git archive HEAD` of it, extracted to a fixed path, so neither
# uncommitted files nor the place the checkout lives can reach the APK. The environment (user, time zone, locale,
# umask, number of CPUs, the directory the build runs in) must not matter either: CI varies all of it and compares.
#
# Writes to <out>:
#   ic-passport-proof-<version>-unsigned.apk          the release APK, unsigned (the maintainer signs it, R14)
#   ic-passport-proof-<version>.cdx.json              the SBOM (CycloneDX)
#   ic-passport-proof-<version>-lgpl-sources.tar.gz   the source of the LGPL libraries inside the APK
#   apk-size.md                                       what the APK is made of
#   SHA256SUMS                                        the sha256 of the files above
#
# Environment: IPP_BUILD_DIR (default /build) is where the work happens, SOURCE (/source) and OUT (/out) are the mounts.
set -euo pipefail

SOURCE="${SOURCE:-/source}"
OUT="${OUT:-/out}"
WORK="${IPP_BUILD_DIR:-/build}"
TOOLS=/opt/toolchain            # JDK, Gradle, Android SDK with platform, build-tools, NDK and CMake
RUST_TOOLS=/opt/prover-toolchain
NOIR_TOOLS=/opt/noir            # nargo and bb
SRC="$WORK/src"

log() { printf '\n== %s  %s\n' "$(date -u +%H:%M:%S)" "$*"; }
fail() { echo "build-release: $*" >&2; exit 1; }
source_git() { git -c safe.directory="$SOURCE" -C "$SOURCE" "$@"; }

# Gradle as the reproducible build runs it: no daemon, no caches, the pinned toolchain.
gradle_build() (
  export JDK_HOME="$TOOLS/jdk17" SDK_HOME="$TOOLS/android-sdk" GRADLE_HOME="$TOOLS/gradle"
  . "$SRC/app/tools/env.sh"
  "$SRC/app/tools/build.sh" "$@"
)

# Maven Central sometimes answers a runner "not found" for something that exists, and Gradle remembers that answer.
# So a failed build is tried once more with a refresh, as android.yml does.
gradle_build_with_retry() {
  gradle_build "$@" || { sleep 20; gradle_build --refresh-dependencies "$@"; }
}

prepare_source() {
  log "Source: $(source_git rev-parse HEAD)"
  [ -z "$(source_git --no-optional-locks status --porcelain)" ] || fail "the checkout has uncommitted changes; only commits are built"
  [ -z "$(ls -A "$OUT")" ] || fail "$OUT is not empty"
  # Nothing from an earlier run in this directory may reach this one.
  rm -rf "$SRC" "${WORK:?}/home" "${WORK:?}/native-sources" "${WORK:?}/circuits"
  mkdir -p "$SRC" "$WORK/home"
  export HOME="$WORK/home" CARGO_HOME="$WORK/home/.cargo" GRADLE_USER_HOME="$WORK/home/.gradle"
  source_git archive --format=tar HEAD | tar -x -C "$SRC"
  # The commit time stands for "now" wherever a build would write a date.
  SOURCE_DATE_EPOCH="$(source_git log -1 --format=%ct)"
  # The app's Version screen names the commit it was built from. The archive has no .git, so Gradle gets it from here.
  IPP_COMMIT="$(source_git rev-parse HEAD)"
  export SOURCE_DATE_EPOCH IPP_COMMIT
}

# libippprover.so: Rust and Barretenberg's C++, compiled for arm64 with the NDK (app/prover-native).
build_prover() (
  . "$SRC/app/prover-native/TOOLCHAIN"
  export PATH="$RUST_TOOLS/rust/bin:$PATH"
  export ANDROID_NDK_HOME="$TOOLS/android-sdk/ndk/$NDK_VERSION" IPP_NATIVE_SOURCES="$WORK/native-sources"
  "$SRC/app/prover-native/fetch-sources.sh" "$IPP_NATIVE_SOURCES"
  "$SRC/app/prover-native/build.sh"
)

# The circuits, compiled twice from source by nargo and bb (which checks that both runs agree). They do not go into the
# APK: the app downloads them from the registry canister and uses a file only if it is the one it pins. So they are
# compiled here to check those pins (check_circuit_pins), not to be shipped.
build_circuits() (
  export PATH="$NOIR_TOOLS:$PATH"
  "$SRC/circuits/deps.sh" fetch
  "$SRC/circuits/scripts/build-app-assets" "$WORK/circuits"
  "$SRC/circuits/deps.sh" verify
)

# The APK pins every circuit by the sha256 of the file and of each of its 1 MiB chunks. The build takes those pins from
# canisters/registry/files.manifest.json (app/core/build.gradle.kts). Two things are checked: that manifest is exactly
# what the circuits compiled above and the SRS give, and the sha256 of every circuit compiled above stands in the APK's
# code. Then the files this APK will accept are the ones this source compiles to.
check_circuit_pins() {
  local apk="$1" circuit pin
  "$SRC/canisters/scripts/files-manifest" check "$WORK/circuits" "$SRC/app/android/src/main/assets/srs" \
    || fail "canisters/registry/files.manifest.json, which the APK's circuit pins come from, is not what the circuits compiled from this source give"
  unzip -p "$apk" 'classes*.dex' > "$WORK/classes.dex" || fail "unzip could not read the code of $apk"
  for circuit in "$WORK"/circuits/*.json; do
    # build-app-assets writes its own manifest next to the circuits
    [ "$(basename "$circuit")" != manifest.json ] || continue
    pin="$(sha256sum < "$circuit" | cut -d' ' -f1)"
    grep -aqF "$pin" "$WORK/classes.dex" || fail "the APK's code does not pin $(basename "$circuit") as it was compiled here (sha256 $pin)"
  done
}

# The SRS goes into the APK's assets: app/tools/build.sh fetches it with srs.sh, which fails unless both files have
# the sha256 recorded in the repository. Here we only check that the APK holds exactly those files.
check_srs_in_apk() {
  local apk="$1" file want
  for file in G1:bn254_g1.dat G2:bn254_g2.dat; do
    want="$(sed -n "s/^${file%%:*}_SHA256=//p" "$SRC/app/prover-native/srs.sh")"
    [ "$(unzip -p "$apk" "assets/srs/${file#*:}" | sha256sum | cut -d' ' -f1)" = "$want" ] \
      || fail "assets/srs/${file#*:} in the APK is not the file srs.sh pins"
  done
}

check_prover_in_apk() {
  local apk="$1" built="$SRC/app/prover-native/out/jniLibs/arm64-v8a/libippprover.so"
  [ "$(unzip -p "$apk" lib/arm64-v8a/libippprover.so | sha256sum)" = "$(sha256sum < "$built")" ] \
    || fail "lib/arm64-v8a/libippprover.so in the APK is not the library that was just built"
}

# Everything the maintainer must be able to rely on after signing: the policy checks, the 16 KiB zip alignment that
# Android 15 devices with 16 KiB pages need for the native libraries, and that the pieces we built are what is inside.
check_apk() {
  local apk="$1"
  (
    export JDK_HOME="$TOOLS/jdk17" SDK_HOME="$TOOLS/android-sdk" GRADLE_HOME="$TOOLS/gradle"
    . "$SRC/app/tools/env.sh"
    "$SRC/app/tools/check-apk.sh" "$apk"
  )
  zipalign -c -P 16 -v 4 "$apk" > /dev/null || fail "the APK is not zip-aligned for 16 KiB pages (zipalign -c -P 16 4)"
  check_prover_in_apk "$apk"
  check_srs_in_apk "$apk"
}

version_name() {
  aapt2 dump badging "$1" | sed -n "s/^package: .* versionName='\([^']*\)'.*/\1/p"
}

runtime_classpath() {
  gradle_build -q :android:dependencies --configuration releaseRuntimeClasspath > "$WORK/runtime-classpath.txt"
}

main() {
  prepare_source
  cd "$SRC"

  log "The prover library"
  build_prover
  log "The circuits"
  build_circuits
  log "The APK (also fetches the SRS, the MRZ reader's sources and the Gradle dependencies, all checked by hash)"
  gradle_build_with_retry assembleRelease
  local built="$SRC/app/android/build/outputs/apk/release/android-release-unsigned.apk"
  log "The circuit pins in the APK are those of the circuits compiled above"
  check_circuit_pins "$built"

  log "Checks on the APK"
  check_apk "$built"
  local version name
  version="$(version_name "$built")"
  [ -n "$version" ] || fail "cannot read the version of the APK"
  name="ic-passport-proof-$version"

  log "Outputs"
  cp "$built" "$OUT/$name-unsigned.apk"
  runtime_classpath
  "$SRC/build/sbom.py" --apk "$OUT/$name-unsigned.apk" --version "$version" --runtime-classpath "$WORK/runtime-classpath.txt" \
    > "$OUT/$name.cdx.json"
  "$SRC/build/lgpl-sources.sh" "$OUT/$name-lgpl-sources.tar.gz"
  "$SRC/build/apk-size.py" "$OUT/$name-unsigned.apk" | tee "$OUT/apk-size.md"
  (cd "$OUT" && sha256sum -- "$name-unsigned.apk" "$name.cdx.json" "$name-lgpl-sources.tar.gz" apk-size.md > SHA256SUMS)
  cat "$OUT/SHA256SUMS"
  # Whoever runs the container may have a restrictive umask, and the files belong to a user the host may not have.
  find "$OUT" -mindepth 1 -exec chmod a+rX {} +
}

main "$@"
