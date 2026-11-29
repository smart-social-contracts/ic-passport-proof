#!/usr/bin/env bash
# Host tests: build the library for this machine and hold it against the pinned nargo, bb and verifier crate,
# first from Rust (tests/prove.rs), then through JNI on a JVM (tests/jni).
#   app/prover-native/test-host.sh <work-dir> [arguments for the Rust tests, e.g. --ignored]
# Environment: see env.sh. On PATH: nargo and bb (circuits/install-toolchain.sh), python3, javac and java.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORK="${1:?usage: test-host.sh <work-dir> [test arguments]}"
shift
. "$HERE/env.sh"
. "$REPO/circuits/TOOLCHAIN"
nargo --version | grep -qx "nargo version = $NARGO_VERSION" || { echo "nargo is not $NARGO_VERSION" >&2; exit 1; }
[ "$(bb --version)" = "$BB_VERSION" ] || { echo "bb is not $BB_VERSION" >&2; exit 1; }

# The circuits, compiled and executed by nargo in a copy, so that the checkout stays as it is.
rm -rf "$WORK/circuits" "$WORK/fixtures" "$WORK/jni"
mkdir -p "$WORK/crypto-py/tests/vectors" "$WORK/jni"   # generate.py writes its vectors next to circuits/
cp -r "$REPO/circuits" "$WORK/circuits"
cp -r "$HERE/tests/circuits" "$WORK/fixtures"
"$REPO/circuits/deps.sh" fetch
(cd "$WORK/circuits" && nargo execute --package toolchain_check)
"$WORK/circuits/vectors/generate.py"
(cd "$WORK/fixtures" && nargo execute --package full_size)

"$HERE/srs.sh" "$WORK/srs"
cargo build --release --locked --manifest-path "$REPO/circuits/verifier-check/Cargo.toml"
export PATH="$CARGO_TARGET_DIR/release:$PATH"

export IPP_TEST_CIRCUITS="$WORK/circuits" IPP_TEST_FIXTURES="$WORK/fixtures" IPP_TEST_SRS="$WORK/srs"
cargo test --release --locked --manifest-path "$HERE/Cargo.toml" -- --test-threads=1 --nocapture "$@"

# The same library through its JNI functions: libippprover.so for this machine, loaded by a JVM.
cargo build --release --locked --manifest-path "$HERE/Cargo.toml"
javac -d "$WORK/jni" "$HERE"/tests/jni/*.java "$HERE"/tests/jni/org/smartsocialcontracts/passportproof/prover/*.java
java -Djava.library.path="$CARGO_TARGET_DIR/release" -cp "$WORK/jni" JniSmoke \
  "$WORK/circuits/target/toolchain_check.json" '{"secret": "1", "salt": "2"}' "$WORK/srs" "$WORK/jni"
bb verify -t evm -k "$WORK/jni/vk" -p "$WORK/jni/proof" -i "$WORK/jni/public_inputs"
verifier-check "$WORK/jni/vk" "$WORK/jni/proof" "$WORK/jni/public_inputs"
echo "host tests passed"
