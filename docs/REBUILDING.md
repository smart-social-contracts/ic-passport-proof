# Rebuilding a release

Anyone can rebuild a release from its source and check that the published APK is that build plus a signature and
nothing else (R10). One command:

```
build/rebuild.sh <tag-or-commit> [release.apk]
```

for example `build/rebuild.sh v0.1.0 ic-passport-proof-0.1.0.apk`. It needs `docker` and `git`, a network connection,
about 15 GB of free disk (the image is 6.7 GB, the build directory 3.4 GB), and an hour or two: Barretenberg, the circuits and the MRZ reader are compiled from source. CI takes 20 to 60 minutes, depending on the load of the runner and on the number of cores. It
installs nothing else on your machine.

It prints `SAME` if the release is the build plus a signature. With no APK given it prints the SHA-256 of the unsigned
build, to compare with the release's `SHA256SUMS`.

A quicker, weaker check needs no build: GitHub's attestation of the release's unsigned APK (and SBOM, LGPL bundle,
`SHA256SUMS`) says which workflow run and commit built it.

```
gh attestation verify ic-passport-proof-<version>-unsigned.apk --repo smart-social-contracts/ic-passport-proof
```

It trusts GitHub's runners and Sigstore; the rebuild trusts neither.

## What it does

1. Clones the repository and checks out the tag. The tag is not trusted by name: the script prints the commit.
2. Builds the container image from that commit's `build/Dockerfile` (below).
3. Runs `build/build-release.sh` in the image. It builds the unsigned release APK from `git archive HEAD` of the
   checkout, at a fixed path, and writes the APK, the SBOM, the LGPL source bundle and `SHA256SUMS` to
   `ipp-rebuild/out/`. The archive has no `.git`, so the script passes the commit's id and time in: the app shows them
   on its Version screen, and they are the same for everyone who builds the commit.
   - `app/prover-native/build.sh`: the prover library, from Rust and Barretenberg's C++ with the pinned NDK;
   - `circuits/scripts/build-app-assets`: the circuits, compiled twice with the pinned `nargo` and `bb`, which must agree.
     They are **not put into the APK**: the app downloads them from the registry canister and uses a file only if it is
     the one it pins (app/README.md, "Circuit files"). They are compiled here to check those pins (last step);
   - `app/prover-native/srs.sh`: the SRS, whose download is checked against the sha256 in the repository;
   - `app/tools/build.sh assembleRelease`: Tesseract and Leptonica, and OpenJPEG (the decoder for the photo of a
     passport), from source, then the APK, with every Gradle dependency checked against
     `app/gradle/verification-metadata.xml`;
   - `app/tools/check-apk.sh` (permissions, native libraries, Google classes, hosts in the code, no circuit in the
     APK), 16 KiB zip alignment, and that the prover and the SRS inside the APK are the files that were built and pinned;
   - `canisters/scripts/files-manifest check`: the APK pins every circuit by the sha256 of the file and of each of its
     1 MiB chunks, and the build takes those pins from `canisters/registry/files.manifest.json`. That manifest must be
     exactly what the circuits compiled in this build give. So the files the rebuilt APK will accept are the ones this
     source compiles to, whoever serves them.
4. If you gave a release APK, runs `build/compare-release.sh`: `apksigcopier compare` copies the release's signature onto the
   unsigned build and has `apksigner` verify the result. That holds only if every other byte is the same.

If it says `DIFFERENT`, `diffoscope` has written `ipp-rebuild/out/diffoscope.html` (and `.txt`). The release's signing block shows
up in it too; the other differences are the news. Please open an issue with the report and the commit.

## What is pinned, and what you trust

| What | How | Where |
|---|---|---|
| The base image | `debian:trixie-slim` by digest | `build/Dockerfile` |
| Debian packages (git, gcc, python3, apksigcopier, diffoscope, ...) | the snapshot.debian.org archive of 23 Nov 2026, the day of the base image | `build/Dockerfile` |
| JDK, Gradle, Android platform, build-tools, NDK, CMake, Rust, nargo, bb | sha256 of each download; the Dockerfile calls the repository's own install scripts, so the pull-request builds and the release build use the same pins | `app/tools/fetch-toolchain.sh`, `app/prover-native/TOOLCHAIN`, `circuits/TOOLCHAIN` |
| Gradle dependencies, plugins included | sha256 of every artifact, no JitPack, no dynamic versions | `app/gradle/verification-metadata.xml` |
| Rust crates | `Cargo.lock` with checksums; noir's crates from one git commit | `app/prover-native/Cargo.lock` |
| Barretenberg and what it fetches | a commit and the sha256 of the checked-out files | `app/prover-native/sources.lock` |
| Noir libraries | a tag and the commit it must point to | `circuits/deps.lock` |
| Tesseract4Android sources, MRZ language data | a commit; sha256 of the data | `app/tools/fetch-tesseract.sh` |
| OpenJPEG sources (photo decoder) | the commit of a tag, and the sha256 over every file of the checkout | `app/tools/fetch-openjpeg.sh` |
| The SRS | sha256 of both files | `app/prover-native/srs.sh` |
| The circuits (downloaded by the app, not in the APK) | sha256 of every compiled file; and of each of its 1 MiB chunks, which is what the APK pins | `circuits/app-assets.manifest.json`; `canisters/registry/files.manifest.json` |

What this does not give you:

- **The image is a trust root.** `docker build` does not make the same image digest twice (file times differ), so the image
  is not pinned by digest, only its contents are: the base by digest, everything installed by hash or by snapshot. Read
  `build/Dockerfile`, it is short. Making the image itself reproducible is future work.
- **Downloads can disappear.** The build fetches from GitHub, Maven Central, Google, crates.io, Gradle, Adoptium and
  Aztec. Each file is checked, but if one is removed the rebuild fails until it is found elsewhere. The LGPL sources are
  attached to every release for that reason; a bundle of all dependencies is not yet.
- **The circuits come from a canister.** The APK does not contain them. What a rebuild gives you is that the APK
  accepts only the circuits this source compiles to (the pins); it says nothing about whether a registry serves them. A
  phone needs them once per kind of document, and without them it cannot prove a document it has not seen before.
- **Both CI builds run on GitHub's machines.** They show that the result does not depend on the runner, the user, the
  time zone, the locale, the umask, the CPU count or the path. They are not independent parties. You are.

## What CI checks

`.github/workflows/release.yml` builds the commit twice and compares every output file byte for byte, and runs
`diffoscope` on any that differs:

| | A | B |
|---|---|---|
| Runner | ubuntu-24.04 | ubuntu-22.04 |
| Started with | `build/rebuild.sh`, as you would | `docker build` and `docker run` |
| User id | the runner's | 12345 |
| Time zone, locale | UTC, none | Pacific/Kiritimati, fr_CH.UTF-8 and `-Duser.language=fr` for every JVM |
| Umask | 022 | 077 |
| CPUs | 4 | 2 (`--cpuset-cpus`) |
| Host name | the runner's | another-host |
| Checkout | the runner's workspace | a long, different path |
| Build directory | `/build` | a long, different path |

It runs when `build/` changes and by hand. `android.yml` stays the check of every pull request; it builds the APK twice as
well, with the same toolchain pins but without the container.

## By hand

The script is only a wrapper. To do it step by step:

```
git clone https://github.com/smart-social-contracts/ic-passport-proof && cd ic-passport-proof
git checkout <tag>
docker build --file build/Dockerfile --tag ipp-build .
mkdir -p work out
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/source:ro" -v "$PWD/work:/build" -v "$PWD/out:/out" ipp-build \
  /source/build/build-release.sh
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/source:ro" -v "$PWD/out:/out" -v /path/to/release.apk:/release.apk:ro ipp-build \
  /source/build/compare-release.sh /release.apk /out/ic-passport-proof-<version>-unsigned.apk /out
```

The first `docker run` refuses to start if the checkout has uncommitted changes, because it builds exactly the commit.

## Not covered yet

- A weekly run that rebuilds the latest release from scratch and compares it with the published, signed APK, to catch
  links that rot and toolchains that drift.
- Rebuilders that are not us: F-Droid and IzzyOnDroid can verify the signed APK with `apksigcopier` once the maintainer's
  signing certificate is published (docs/phase0/app-stack.md, section 7.6).
