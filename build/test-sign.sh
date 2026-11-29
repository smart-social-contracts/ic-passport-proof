#!/usr/bin/env bash
# Sign a copy of the unsigned APK with a throwaway TEST key, and check that the signature can be copied back onto the
# unsigned APK (R14). This is the dry run of what the maintainer does with the release key (docs/RELEASING.md).
#   build/test-sign.sh <unsigned.apk> <test-signed.apk>
# Needs the pinned JDK and build-tools on PATH, and apksigcopier: the build container has them.
# The key is made here, used once and deleted with the script's temporary directory. It is NOT the release key, which
# lives on the maintainer's hardware key and which nothing in this repository can reach. An APK signed with this key
# says so in its certificate and must never be offered as a real release.
set -euo pipefail
UNSIGNED="${1:?usage: test-sign.sh <unsigned.apk> <test-signed.apk>}"
SIGNED="${2:?usage: test-sign.sh <unsigned.apk> <test-signed.apk>}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
IPP_TEST_KEY_PASSWORD="$(head -c 24 /dev/urandom | base64)"
export IPP_TEST_KEY_PASSWORD

keytool -genkeypair -keystore "$TMP/test-key.p12" -storetype PKCS12 -alias test-key \
  -storepass:env IPP_TEST_KEY_PASSWORD -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA -validity 30 \
  -dname "CN=ic-passport-proof TEST KEY - NOT THE RELEASE KEY, O=Test only" 2>/dev/null

# --alignment-preserved: without it apksigner re-pads the zip and apksigcopier then sees a different file
# (build-tools 35 and later; docs/phase0/app-stack.md, section 7.5).
apksigner sign --ks "$TMP/test-key.p12" --ks-pass env:IPP_TEST_KEY_PASSWORD --alignment-preserved --out "$SIGNED" "$UNSIGNED"
apksigner verify --print-certs "$SIGNED" | grep -E 'certificate DN|Verifies'

# Only the signature may differ from the unsigned build: the check a third party runs on a release.
"$(dirname "$0")/compare-release.sh" "$SIGNED" "$UNSIGNED" "$(dirname "$SIGNED")"
