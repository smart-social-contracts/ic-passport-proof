#!/usr/bin/env bash
# Build the canister into $IPP_BUILD/wasm (run fetch-tools.sh first):
#   ipp_registry.wasm                the registry canister: the one to install
#   ipp_registry_mock_verifier.wasm  TEST DOUBLE for the tests of the registry's rules: the same code with the
#                                    `mock-verifier` feature, which checks no proof. Never deployed.
# The interface is canisters/registry/registry.did; `cargo test -p ipp_registry` (scripts/test.sh) fails if the file
# and the code differ. Locally run it through canisters/sandbox.sh.
#
# REPRODUCIBLE: the two files are byte for byte the same wherever and by whoever they are built, so that anyone can
# rebuild a deployed canister from its commit and compare the sha256 with the module hash the IC reports
# (scripts/verify-module.sh). That holds for the pinned toolchain (rust-toolchain.toml) and Cargo.lock, whatever the
# checkout path, IPP_BUILD, CARGO_HOME, user, locale, time zone, umask and number of CPUs. What makes it so:
#   - --remap-path-prefix, below: rustc writes the path of each source file into the wasm (the location of every
#     panic), those of the dependencies under CARGO_HOME. Without the flags the module differs from one build folder
#     to the next and tells where the builder's home is. Only CARGO_HOME shows today (the crates of this workspace
#     are written relative); the other folders are renamed too, so that a path dependency, generated code or a
#     toolchain with its sources cannot put the checkout, the target folder or the rustup folder into the module;
#   - codegen-units = 1 and lto, in Cargo.toml: one compilation unit, so the number of CPUs does not matter;
#   - the environment the build reads is fixed below: RUSTFLAGS (so that no flag set elsewhere, in a cargo config
#     file too, gets in), the locale, the time zone and SOURCE_DATE_EPOCH.
# A wasm module has no build id or timestamp, and nothing here post-processes it: the file is what rustc and its
# linker write. canisters.yml builds it twice, on two runner images, and fails unless the two are identical.
set -euo pipefail
S="$(cd "$(dirname "$0")/.." && pwd)"
R="$(cd "$S/.." && pwd)"
B="${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/canister}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$B/target}"
cd "$S"
mkdir -p "$B/wasm"
built="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ipp_registry.wasm"

# rustc applies the LAST of the remappings that match a path, so a folder that can lie inside another comes after it
# (the build folder, with cargo's home and the target folder, can be in the checkout).
unset CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS
export RUSTFLAGS="--remap-path-prefix=$R=/ipp-checkout --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$CARGO_TARGET_DIR=/target"
export SOURCE_DATE_EPOCH=1 TZ=UTC LC_ALL=C

# Both builds write the same file, so each is copied before the next. The canister is built last: what stays in the
# target folder is the real one.
cargo build -q --locked --release --target wasm32-unknown-unknown -p ipp_registry --features mock-verifier
cp "$built" "$B/wasm/ipp_registry_mock_verifier.wasm"
cargo build -q --locked --release --target wasm32-unknown-unknown -p ipp_registry
cp "$built" "$B/wasm/ipp_registry.wasm"
ls -l "$B/wasm/"
sha256sum "$B/wasm/ipp_registry.wasm"
