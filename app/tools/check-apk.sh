#!/usr/bin/env bash
# Policy checks on a built APK (R2, R3, R7, R12). Fails on the first violation.
#   tools/check-apk.sh path/to/app.apk
# Needs aapt2 from the pinned build-tools (ANDROID_HOME, see env.sh), unzip and grep.
set -euo pipefail
apk=${1:?usage: check-apk.sh <apk>}
here="$(cd "$(dirname "$0")" && pwd)"
aapt2="$ANDROID_HOME/build-tools/35.0.0/aapt2"
fail() { echo "check-apk: FAIL: $*" >&2; exit 1; }

# R7: the permissions are exactly NFC, INTERNET and CAMERA.
perms=$("$aapt2" dump permissions "$apk" | sed -n "s/^uses-permission: name='\(.*\)'.*/\1/p" | sort | tr '\n' ' ')
want="android.permission.CAMERA android.permission.INTERNET android.permission.NFC "
[ "$perms" = "$want" ] || fail "permissions are '$perms', expected '$want'"

# No services, receivers or providers, including ones a library merges into the manifest.
"$aapt2" dump xmltree --file AndroidManifest.xml "$apk" | grep -E '^\s*E: (service|receiver|provider)\b' && fail "manifest declares a service, receiver or provider"

# R12: every native library in the APK is one we built, and it is listed.
libs=$(unzip -Z1 "$apk" | grep -E '\.so$' | sed 's|.*/||' | sort -u || true)
for lib in $libs; do
  grep -qxF "$lib" <(grep -v '^#' "$here/native-allowlist.txt") || fail "native library $lib is not in tools/native-allowlist.txt"
done

# R3: no Google services, Firebase, ML Kit or Play classes in the dex files.
if unzip -p "$apk" 'classes*.dex' | grep -aqE 'com/google/android/(gms|play|datatransport)|com/google/firebase|com/google/mlkit|androidx/'; then
  fail "dex files reference Google services, Firebase, ML Kit, Play or AndroidX classes"
fi

# R2: no URL in the dex files or resources names a host other than a boundary node or a local replica.
# schemas.android.com is an XML namespace, www.bouncycastle.org and similar appear in documentation strings only.
hosts=$( { unzip -p "$apk" 'classes*.dex' 'resources.arsc'; "$aapt2" dump xmltree --file AndroidManifest.xml "$apk"; } \
  | grep -aoE '(https?|wss?)://[A-Za-z0-9._-]+' | sed -E 's|^[a-z]+://||' | sort -u || true)
for h in $hosts; do
  case $h in
    icp-api.io|icp0.io|ic0.app|*.icp0.io|*.ic0.app|localhost|127.0.0.1|schemas.android.com) ;;
    *) grep -qxF "$h" <(grep -v '^#' "$here/url-allowlist.txt") || fail "APK contains a URL with host '$h' (add it to tools/url-allowlist.txt only if it is documentation text, never a request target)" ;;
  esac
done
echo "check-apk: OK ($apk)"
