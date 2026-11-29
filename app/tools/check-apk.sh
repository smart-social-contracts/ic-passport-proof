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

# R1, R2, R9: the photo of a passport is decoded from memory and nothing else. The JPEG 2000 decoder is in the APK, the one
# function it exports is the one the app's code declares, and it imports nothing that opens a file or a connection, runs a
# program, logs or prints on its own, so a decoder that read or wrote or sent anything could not get past this. (OpenJPEG's
# functions that dump a picture's description write to a FILE the caller hands them: they are in the library because its
# codec object points to them, never called, and the app hands them nothing; fprintf, fputc, fwrite and stdout are therefore
# not on the list.)
jp2="lib/arm64-v8a/libippjp2.so"
entries="$(unzip -Z1 "$apk")"
grep -qxF "$jp2" <<<"$entries" || fail "the APK has no $jp2"
nm="$ANDROID_HOME/ndk/27.1.12297006/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
unzip -p "$apk" "$jp2" > "$work/libippjp2.so"
exported="$("$nm" -D --defined-only "$work/libippjp2.so" | awk '{print $3}' | sort | tr '\n' ' ')"
[ "$exported" = "Java_org_smartsocialcontracts_passportproof_jp2_Jpeg2000_decode " ] || fail "$jp2 exports '$exported', expected its one JNI function"
forbidden='^(socket|connect|bind|listen|accept|accept4|send|sendto|sendmsg|recv|recvfrom|recvmsg|getaddrinfo|gethostbyname|open|open64|openat|creat|fopen|fopen64|freopen|fdopen|popen|unlink|remove|rename|mkdir|dlopen|dlsym|system|execve|execv|execvp|fork|posix_spawn|syslog|write|puts|putchar|printf|__printf_chk|__android_log_.*)$'
bad="$("$nm" -D --undefined-only "$work/libippjp2.so" | awk '{print $2}' | sed 's/@.*//' | grep -E "$forbidden" || true)"
[ -z "$bad" ] || fail "$jp2 imports what opens files or connections, runs programs, logs or prints: $(echo $bad)"
# The dex files go to a file before they are searched: `grep -q` stops at its first match, which kills `unzip` on the other end
# of a pipe, and with pipefail that failed pipeline would read as "no match".
unzip -p "$apk" 'classes*.dex' > "$work/classes.dex"
grep -aq 'org/smartsocialcontracts/passportproof/jp2/Jpeg2000' "$work/classes.dex" || fail "the app's code does not name the class that $jp2 exports its function for"

# R3: no Google services, Firebase, ML Kit or Play classes in the dex files.
if grep -aqE 'com/google/android/(gms|play|datatransport)|com/google/firebase|com/google/mlkit|androidx/' "$work/classes.dex"; then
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
