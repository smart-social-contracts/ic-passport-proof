# ic-passport-proof Android app

A native Kotlin app that reads a passport chip over NFC, proves facts about it on the phone, and sends the proof to
an Internet Computer canister. The decisions behind the stack are in
[docs/decisions/0001-stack.md](../docs/decisions/0001-stack.md) and
[docs/phase0/app-stack.md](../docs/phase0/app-stack.md). The contract with the canisters is
[docs/design/protocol.md](../docs/design/protocol.md).

## Layout

| Path | What |
|---|---|
| `core/` | Plain JVM Kotlin: protocol encodings, IC client, proof flow. No Android classes, so tests run on the JVM. |
| `android/` | The app: plain Views and framework APIs only. No AndroidX, no Google libraries (R3, R12). |
| `tools/` | Toolchain download with checksums, the build sandbox, the APK policy check. |
| `gradle/` | Version catalog (exact versions) and `verification-metadata.xml` (SHA-256 of every dependency, R13). |

`applicationId` is `org.smartsocialcontracts.passportproof.dev`. `minSdk` is 24.

## Build

The toolchain is pinned: Temurin JDK 17.0.21+2, Gradle 8.13, Android platform 35, build-tools 35.0.0. There is no
Gradle wrapper jar on purpose (no prebuilt binary in the repository, R12): `tools/fetch-toolchain.sh` downloads Gradle
and checks its SHA-256.

```
tools/fetch-toolchain.sh ~/ipp-toolchain
export JDK_HOME=~/ipp-toolchain/jdk17 SDK_HOME=~/ipp-toolchain/android-sdk GRADLE_HOME=~/ipp-toolchain/gradle
. tools/env.sh
tools/build.sh :core:test :android:testDebugUnitTest assembleRelease   # unsigned APK
tools/check-apk.sh android/build/outputs/apk/release/android-release-unsigned.apk
```

Third-party build code (Gradle, AGP, plugins) should run in a sandbox: `tools/sandbox.sh tools/build.sh ...` runs it in
`bwrap` with the home directory, `/run` and `/tmp` hidden and only the build folder writable.

After a dependency change, regenerate the checksums, read the diff, and commit it:

```
tools/build.sh --write-verification-metadata sha256 --continue :core:test :android:testDebugUnitTest assembleDebug assembleRelease
```

## IC client (`core/.../ic`)

Our own client, about 1,100 lines, for an anonymous caller (docs/phase0/app-stack.md, section 6):

| File | What |
|---|---|
| `Cbor.kt`, `Leb128.kt`, `Principal.kt` | CBOR (bounded, no floats or indefinite lengths), LEB128, principal text |
| `RequestId.kt` | the representation-independent hash; tested with the interface spec's example |
| `HashTree.kt`, `Certificate.kt`, `Bls.kt` | state tree, delegation and canister-range checks, BLS12-381 check with BouncyCastle |
| `IcAgent.kt` | `call` (certified, replicated: v4 then v3, polling `read_state` after a 202) and `query` (not certified) |
| `IcHttpTransport.kt` | the only class that opens a connection; refuses other hosts, never follows redirects |
| `Candid.kt` | encoder for the types the app sends, decoder driven by the message's own type table |

Rules for callers: anything the app shows the user or acts on (`request_info`, `submit_proof`) goes through
`IcAgent.call`, so a boundary node cannot change it. `IcAgent.query` is for data the proof itself pins (the document
tree's `leaves`): a wrong answer only makes the proof fail. The mainnet root key is hard-coded in `RootKey`; a local
replica's key is passed in explicitly. The certificate check is tested on a real mainnet certificate (2022) with a
delegation, and on every bit-flipped variant of it.

## Policy tests (R2, R3, R7, R12, R13)

They run with the unit tests and in `tools/check-apk.sh`, and fail the build on:

- any URL in shipped code or configuration whose host is not an IC boundary node (`icp-api.io`, `icp0.io`, `ic0.app`,
  and `localhost` for tests). Keep other URLs out of source comments, put them in docs;
- any code that opens a connection outside the one transport class, which refuses other hosts itself (`HostPolicy`);
- any permission besides NFC, INTERNET and CAMERA, and any service, receiver or provider in the manifest;
- a dependency from Google services, Firebase, ML Kit, Play, analytics, crash reporting or install referrer, or any
  AndroidX library;
- JitPack, `mavenLocal`, dynamic versions, or a missing `verification-metadata.xml`;
- a native library that is not in `tools/native-allowlist.txt`.

## Reproducibility

CI (`.github/workflows/android.yml`) builds the unsigned release APK twice from the same commit on two runner images
(`ubuntu-24.04`, `ubuntu-22.04`), from different paths, with a different locale, time zone, umask and worker count,
and fails unless the SHA-256 of the two APKs is equal. Release signing is not done here (R14).
