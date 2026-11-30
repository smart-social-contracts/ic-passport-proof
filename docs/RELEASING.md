# Releasing

Only the maintainer signs and publishes a release (BRIEF.md sections 5 R14 and 8). CI prepares a **draft** and nothing
more: it never holds the release key, never publishes, and never creates a tag. This page is what the maintainer decides
first and does after.

## Decide first

These are not engineering choices, and the pipeline cannot make them.

1. **The product name and branding** (R20). The repository, the file names and the licence screen say `ic-passport-proof`,
   a working name.
2. **The `applicationId`.** It is `org.smartsocialcontracts.passportproof.dev` (`app/android/build.gradle.kts`). The `.dev`
   marks a development build. Android takes a different id for a different app, so the id you publish is the id forever:
   users cannot update from one id to another. Change it, or confirm it, before the first release. R20: not an id of
   ZKPassport, Rarimo or Self.
3. **The signing key.** Which hardware key and which certificate sign the APK. Android accepts an update only if the new APK
   has the same signing certificate, so this is as permanent as the id. Give the certificate a long validity, and publish its
   SHA-256 fingerprint here and in the release notes, so that anyone can check it, and so that F-Droid can later verify the
   signed APK against a rebuild (`AllowedAPKSigningKeys`).
4. **The key that signs `SHA256SUMS`.** An OpenPGP key (the steps below use `gpg`) or an SSH signing key. Publish its
   fingerprint in this repository, in a commit of its own, before the first release.
5. **That v0.1.0 is done.** The definition, from BRIEF.md section 7:
   - a third party rebuilds the release APK bit-for-bit from the tag with one command (`build/rebuild.sh`, docs/REBUILDING.md);
   - the app proves "nationality" and "age >= N" for a real passport on a 4 GB phone, without network calls other than the
     target canister;
   - the canister verifies the proof and rejects a replayed or rebound one;
   - trust-anchor updates go through the logged path;
   - no requirement R1 to R20 is open without a written, maintainer-accepted exception.

   The pipeline shows the first line only. The second needs the maintainer's own passport and a phone: nothing in this
   repository has run on a phone. For the last line, the exceptions are written in
   [docs/decisions/0001-stack.md](decisions/0001-stack.md) (for instance, R5 narrowed from "AA and/or CA" to AA, which it asks
   the maintainer to accept) and in `docs/STATUS.md`.
6. **The registry the app talks to.** The app answers only the registry canisters listed in
   `app/core/src/main/kotlin/org/smartsocialcontracts/passportproof/core/KnownRegistries.kt`, which is empty until a
   registry is deployed. A release built with the list empty answers no request: put the registry's canister id there
   (and merge) before the tag, and fill the registry's requester list (canisters/README.md, "What a deployer needs").

## Make the draft

1. Set `versionName` (and raise `versionCode`) in `app/android/build.gradle.kts`, and merge. The draft's tag must be
   `v<versionName>`; the workflow refuses a tag that is not.
2. If a library of the APK that is LGPL (JMRTD, SCUBA, cert-cvc) changed, update `build/lgpl-sources.lock` with it; the
   workflow checks that the pinned versions are the ones the APK is built with.
3. Actions, **release**, Run workflow: branch `main`, `draft` ticked, `tag` = `v<versionName>`. It builds the commit twice
   (docs/REBUILDING.md), fails if the two differ, then signs a copy with a throwaway test key and creates the draft.

The workflow also records GitHub **artifact attestations** (signed SLSA build provenance, through Sigstore) for the
unsigned APK, the SBOM, the LGPL bundle and `SHA256SUMS`: each says this repository's `release` workflow built the file
from the draft's commit, in a given run. Anyone can check one with
`gh attestation verify <file> --repo smart-social-contracts/ic-passport-proof`. They complement the two builds and
`build/rebuild.sh`; they do not replace your signature, which Android needs to install and update the app.

The draft holds the unsigned APK, the test-signed APK, `SHA256SUMS`, the SBOM and the LGPL source bundle. Its notes say that it is
a draft, test-signed, never run on a phone, synthetic data only and not for real use. The tag does not exist yet: it is
created when you publish, at the commit the draft points to.

## Sign and publish

On your own machine, with the hardware key plugged in. Use the pinned `apksigner` of the build container, or any
`apksigner` of build-tools 35.0.0 or later: **`--alignment-preserved` is not available before 35, and without it
`apksigner` re-pads the zip, which makes the signed APK differ from the build in more than the signature** (docs/phase0/app-stack.md,
section 7.5). Do not sign with Gradle or Android Studio.

1. **Download the draft's assets** and check them against the draft's `SHA256SUMS`:

   ```
   sha256sum --check SHA256SUMS
   ```

2. **Rebuild it yourself** and check that you get the same unsigned APK as the draft. This also shows that the build does not
   depend on CI:

   ```
   build/rebuild.sh <commit the draft points to> ic-passport-proof-<version>-TEST-SIGNED.apk
   ```

   It must say `SAME`. (The test-signed APK is the unsigned build plus the throwaway signature, so it is a valid thing to
   compare with.)

3. **Sign the unsigned APK** with `apksigner` over PKCS#11, on the hardware key:

   ```
   apksigner sign \
     --ks NONE --ks-type PKCS11 \
     --provider-class sun.security.pkcs11.SunPKCS11 --provider-arg pkcs11.cfg \
     --ks-key-alias <alias of the key on the token> \
     --alignment-preserved \
     --out ic-passport-proof-<version>.apk ic-passport-proof-<version>-unsigned.apk
   ```

   `pkcs11.cfg` names the token's PKCS#11 module, for example for a YubiKey:

   ```
   name = YubiKey
   library = /usr/lib/x86_64-linux-gnu/libykcs11.so
   slotListIndex = 0
   ```

   `apksigner` asks for the token's PIN. The key needs its certificate on the token. Because the app's `minSdk` is 24,
   `apksigner` makes v2 and v3 signatures only, which is what the build expects.

   *These commands follow apksigner's documentation and have not been run against our hardware key.* Try them first on a copy of
   the unsigned APK, and check the result as in step 4 before signing the real one.

4. **Check the signature, and that only the signature was added:**

   ```
   apksigner verify --print-certs ic-passport-proof-<version>.apk
   apksigcopier compare ic-passport-proof-<version>.apk ic-passport-proof-<version>-unsigned.apk --unsigned
   ```

   The first prints the certificate: its SHA-256 must be the fingerprint you published. The second prints nothing and
   exits 0 if the signed APK is the unsigned build plus the signature. (`apksigcopier` needs `apksigner` on the path.)

5. **Write the checksums and sign them.** `SHA256SUMS` of the release lists what you publish: the signed APK, the SBOM and
   the LGPL bundle (the SBOM names the unsigned APK's hash: the signed one differs from it by the signature only), and
   the unsigned APK. Not the test-signed APK. The unsigned APK cannot be installed; it stays in the release so that
   anyone can check its attestation with `gh attestation verify` and then that your signed APK is it plus a signature,
   with `apksigcopier compare`, without rebuilding.

   ```
   sha256sum ic-passport-proof-<version>.apk ic-passport-proof-<version>-unsigned.apk ic-passport-proof-<version>.cdx.json ic-passport-proof-<version>-lgpl-sources.tar.gz > SHA256SUMS
   gpg --armor --detach-sign --output SHA256SUMS.asc SHA256SUMS
   gpg --verify SHA256SUMS.asc SHA256SUMS
   ```

6. **Edit the draft.** Delete the test-signed APK and the old `SHA256SUMS` from it; keep the unsigned APK. Upload the signed APK,
   the new `SHA256SUMS` and `SHA256SUMS.asc`. Rewrite the notes: remove the draft text, state the signing certificate's
   fingerprint and the fingerprint of the key that signs `SHA256SUMS`, and say what has been tested on which phones.
   If something in the notes is not true yet, do not publish.

7. **Publish.** GitHub creates the tag `v<version>` at the commit of the draft. Then check that `build/rebuild.sh v<version>
   <signed apk>` says `SAME` from the published tag.

If any check fails, stop and do not publish. Nothing is lost: the draft can be deleted and made again.

## What the APK weighs

`build/apk-size.py` prints this for every build (the draft's notes and the workflow run's summary carry it). Measured on
30 Nov 2026 on a local build of the unsigned release APK, from the branch that took the compiled circuits out of the APK:

| Part | Files | Uncompressed | In the APK | Share |
|---|---:|---:|---:|---:|
| SRS (`assets/srs`, 2^20 G1 points and the G2 point) | 2 | 64.0 MiB | 64.0 MiB | 61.6% |
| prover library (`libippprover.so`, arm64) | 1 | 18.8 MiB | 18.8 MiB | 18.1% |
| MRZ language data (`assets/tessdata`) | 1 | 10.9 MiB | 10.4 MiB | 10.0% |
| other native libraries (Tesseract, Leptonica, libjpeg, libpng) | 4 | 7.5 MiB | 7.5 MiB | 7.2% |
| dex code | 1 | 6.6 MiB | 2.6 MiB | 2.5% |
| JPEG 2000 decoder (`libippjp2.so`) | 1 | 0.2 MiB | 0.2 MiB | 0.2% |
| resources, manifest, licences, zip structure | 45 | 0.5 MiB | 0.4 MiB | 0.4% |
| **APK file** | | | **103.9 MiB** (108,948,092 bytes) | |

- **The compiled circuits are not in the APK.** The app downloads the ones a document needs from the registry canister
  and holds each to the sha256 pins in its code (app/README.md, "Circuit files"); `app/tools/check-apk.sh` fails on an APK
  that has one. With all 48 of them (109.1 MiB, 76.5 MiB after the zip's compression) a debug build of main was
  182.2 MiB (191,065,342 bytes); the same debug build without them is 105.7 MiB (110,838,806 bytes). A phone then
  fetches 20 to 31 MiB for the first document of a kind (2 to 16 MiB that the document needs, and others so that the
  download says less about it), or all 109 MiB at once if the user asks for that.
- **The SRS is now the largest part, and it stays.** It does not compress (64.0 MiB in the zip for 64.0 MiB of file): it
  is a list of curve points. Its size does not depend on the circuits except through the largest one: 2^20 points is the
  next power of two above what the biggest circuits need. Every proof needs all of it, whatever the document, and the
  prover loads it once per process, so downloading it on demand would save nobody a byte: it would move 64 MiB from the
  installation to the first proof (about a minute at 10 Mbit/s, while a request waits) and make every first proof
  depend on a download. Without it the APK would be 39.9 MiB. The price of shipping it is that every update of the app
  carries it again.
- The native libraries are stored uncompressed and aligned to 16 KiB, so the system can map them from the APK. The prover
  library alone would shrink by about 11 MB if it were compressed (its gzip is 7.6 MB, `app/prover-native/README.md`), at
  the price of unpacking it to the phone's storage.
