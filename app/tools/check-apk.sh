#!/usr/bin/env bash
# Policy checks on a built APK (R2, R3, R7, R12). Fails on the first violation, and on anything it could not look at.
#   tools/check-apk.sh path/to/app.apk
# Needs aapt2 from the pinned build-tools (ANDROID_HOME, see env.sh), unzip, grep and sha256sum.
set -euo pipefail
apk=${1:?usage: check-apk.sh <apk>}
here="$(cd "$(dirname "$0")" && pwd)"
aapt2="$ANDROID_HOME/build-tools/35.0.0/aapt2"
fail() { echo "check-apk: FAIL: $*" >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Is there a match? grep says 0 for yes, 1 for no and 2 for "could not search": only the first two are answers, and an error
# must not read as "no" (a check that cannot look must fail, not pass). Reads a file or standard input. Never put grep -q at
# the end of a pipe in this script: it stops at its first match, the command before it dies of SIGPIPE, and under pipefail
# that failed pipeline reads as "no match".
found() {
  local status=0
  grep "$@" >/dev/null || status=$?
  case $status in
    0) return 0 ;;
    1) return 1 ;;
    *) fail "grep could not search ($status): $*" ;;
  esac
}

# R7: the permissions are exactly NFC, INTERNET and CAMERA.
perms=$("$aapt2" dump permissions "$apk" | sed -n "s/^uses-permission: name='\(.*\)'.*/\1/p" | sort | tr '\n' ' ') || fail "aapt2 could not read the permissions of $apk"
want="android.permission.CAMERA android.permission.INTERNET android.permission.NFC "
[ "$perms" = "$want" ] || fail "permissions are '$perms', expected '$want'"

# No services, receivers or providers, including ones a library merges into the manifest.
manifest="$("$aapt2" dump xmltree --file AndroidManifest.xml "$apk")" || fail "aapt2 could not read the manifest of $apk"
if found -E '^\s*E: (service|receiver|provider)\b' <<<"$manifest"; then fail "manifest declares a service, receiver or provider"; fi

# R12: every native library in the APK is one we built, and it is listed.
entries="$(unzip -Z1 "$apk")" || fail "unzip could not list $apk"
libs="$(grep -E '\.so$' <<<"$entries" | sed 's|.*/||' | sort -u)" || fail "the APK has no native libraries, or its list could not be read"
for lib in $libs; do
  found -qxF "$lib" <(grep -v '^#' "$here/native-allowlist.txt") || fail "native library $lib is not in tools/native-allowlist.txt"
done

# R1, R2, R9: the photo of a passport is decoded from memory and nothing else. The JPEG 2000 decoder is in the APK, the one
# function it exports is the one the app's code declares, and it imports exactly the functions of tools/libippjp2-imports.txt
# from the system: memory, strings, numbers and the loader's own, nothing that opens a file, a socket or a log or runs a
# program. That is a tripwire, not a proof: code can make system calls without importing anything. What it stops is the
# decoder growing a use of the C library's files, sockets, logging or processes without the list changing in a diff.
jp2="lib/arm64-v8a/libippjp2.so"
found -qxF "$jp2" <<<"$entries" || fail "the APK has no $jp2"
nm="$ANDROID_HOME/ndk/27.1.12297006/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm"
unzip -p "$apk" "$jp2" > "$work/libippjp2.so" || fail "unzip could not read $jp2"
exported="$("$nm" -D --defined-only "$work/libippjp2.so" | awk '{print $3}' | sort | tr '\n' ' ')" || fail "llvm-nm could not read $jp2"
[ "$exported" = "Java_org_smartsocialcontracts_passportproof_jp2_Jpeg2000_decode " ] || fail "$jp2 exports '$exported', expected its one JNI function"
imported="$("$nm" -D --undefined-only "$work/libippjp2.so" | awk '{print $2}' | sed 's/@.*//' | sort -u)" || fail "llvm-nm could not read the imports of $jp2"
allowed="$(grep -v '^#' "$here/libippjp2-imports.txt" | sort -u)" || fail "tools/libippjp2-imports.txt could not be read"
if [ "$imported" != "$allowed" ]; then
  extra="$(comm -23 <(echo "$imported") <(echo "$allowed") | tr '\n' ' ')"
  missing="$(comm -13 <(echo "$imported") <(echo "$allowed") | tr '\n' ' ')"
  fail "$jp2 imports other functions than tools/libippjp2-imports.txt lists. Imported but not listed: ${extra:-none}. Listed but not imported: ${missing:-none}"
fi

# The compiled circuits are not in the APK (they were 76 MiB of it): the app downloads them and holds each to its pin.
# assets/circuits/ is where the build used to put them, so nothing may be there. And no asset of another name may be
# one: the sha256 of every asset is held against the sha256 of every circuit as it is compiled
# (circuits/app-assets.manifest.json, which the app's own pins are tested against).
if found -E '^assets/circuits/' <<<"$entries"; then fail "the APK contains compiled circuits (assets/circuits/); the app downloads them, they are not shipped"; fi
circuits="$(grep -oE '"[a-z0-9_]+\.json": *"[0-9a-f]{64}"' "$here/../../circuits/app-assets.manifest.json" | grep -oE '[0-9a-f]{64}')" \
  || fail "the sha256 of the compiled circuits could not be read from circuits/app-assets.manifest.json"
assets="$(grep -E '^assets/' <<<"$entries" || [ $? -eq 1 ])" || fail "grep could not list the assets of $apk"
while IFS= read -r asset; do
  [ -n "$asset" ] || continue
  sum="$(unzip -p "$apk" "$asset" </dev/null | sha256sum | cut -d' ' -f1)" || fail "unzip could not read $asset"
  if found -qxF "$sum" <<<"$circuits"; then fail "the APK contains a compiled circuit as $asset; the app downloads them, they are not shipped"; fi
done <<<"$assets"

# The dex files go to a file before they are searched (see found).
unzip -p "$apk" 'classes*.dex' > "$work/classes.dex" || fail "unzip could not read the dex files of $apk"
found -aq 'org/smartsocialcontracts/passportproof/jp2/Jpeg2000' "$work/classes.dex" || fail "the app's code does not name the class that $jp2 exports its function for"

# R3: no Google services, Firebase, ML Kit or Play classes in the dex files.
if found -aqE 'com/google/android/(gms|play|datatransport)|com/google/firebase|com/google/mlkit|androidx/' "$work/classes.dex"; then
  fail "dex files reference Google services, Firebase, ML Kit, Play or AndroidX classes"
fi

# R2: no URL in the dex files or resources names a host other than a boundary node's API or a local replica. A host below
# one (<canister id>.icp0.io, <canister id>.raw.icp0.io) is not one: the app asks canisters through the API only.
# schemas.android.com is an XML namespace, www.bouncycastle.org and similar appear in documentation strings only.
cp "$work/classes.dex" "$work/text"
unzip -p "$apk" 'resources.arsc' >> "$work/text" || fail "unzip could not read resources.arsc of $apk"
printf '%s\n' "$manifest" >> "$work/text"
urls="$(grep -aoE '(https?|wss?)://[A-Za-z0-9._-]+' "$work/text" || [ $? -eq 1 ])" || fail "grep could not search the APK's text for URLs" # no URL at all is an answer, an error is not
hosts="$(sed -E 's|^[a-z]+://||' <<<"$urls" | sort -u)"
for h in $hosts; do
  case $h in
    icp-api.io|icp0.io|ic0.app|localhost|127.0.0.1|schemas.android.com) ;;
    *) found -qxF "$h" <(grep -v '^#' "$here/url-allowlist.txt") || fail "APK contains a URL with host '$h' (add it to tools/url-allowlist.txt only if it is documentation text, never a request target)" ;;
  esac
done
echo "check-apk: OK ($apk)"
