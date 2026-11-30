# Brief: a passport proof app for the Internet Computer

**Status:** planning. Written 28 Nov 2026 by the maintainers of [smart-social-contracts](https://github.com/smart-social-contracts)
as the starting brief for the engineer, human or AI agent, who builds this product. Read it all before starting.

## 1. Goal

Build an open-source product that lets a person prove facts from the NFC chip of their passport to a canister on the
Internet Computer, without revealing the passport data. Example facts are "nationality is X", "older than 18",
"document not expired", and "this is one unique document".

The product has two parts:

1. **An Android app.** It reads the passport chip, makes a zero-knowledge proof on the phone, and sends the proof
   straight to a canister.
2. **One or more IC canisters.** They verify the proof on chain, keep the trust anchors (country certificates and
   circuit verification keys), and record a per-service unique identifier.

The product is **standalone**: a documented canister API that any IC app can call. Wiring it into our governance
platform (Realms) is out of scope and will be done later by our team.

Two qualities matter more than features:

- **Security.** The passport data never leaves the phone. There is no telemetry, no hidden network calls, and no
  dependency on Google services.
- **Reproducible builds.** Anyone can rebuild the published APK from the source tag and get the same bytes,
  apart from the signature.

## 2. Why we are building it (what we learned, Nov 2026)

We used Rarimo's RariMe app for passport checks, and it stopped working. We then evaluated the alternatives.

**Rarimo / RariMe**
- The `rarime.com` zone was removed from DNS in Nov 2026, so the app's verifier at `api.app.rarime.com` no longer resolves.
- The Rarimo L2 (chain 7368) shut down on 18 Nov 2026
  ([rarimo/docs#80](https://github.com/rarimo/docs/pull/80)). The passport registry moved to Gnosis
  ([rarimo/docs#79](https://github.com/rarimo/docs/pull/79)).
- Rarimo confirmed that the standalone app is discontinued. Integrators are expected to embed
  [`@rarimo/rarime-rn-sdk`](https://github.com/rarimo/rarime-rn-sdk) (MIT) in their own app and self-host the relayer
  and verificator.
- Rarimo's circuits are [`passport-zk-circuits`](https://github.com/rarimo/passport-zk-circuits) (Circom/Groth16) and
  `circuits-noir`.

**ZKPassport** ([zkpassport.id](https://zkpassport.id), [github.com/zkpassport](https://github.com/zkpassport))
- It was built by Obsidion Labs (UK). Aztec Labs acquired it in May 2026 and said the protocol and the iOS app would
  stay open source.
- The SDK README says it has had internal audits but **no external audit**.
- **The app repo is a single snapshot.** [`zkpassport/mobile-app`](https://github.com/zkpassport/mobile-app)
  has one commit, `c52f5ef` "Initial public release" (17 Jul 2026, version 1.3.0, Apache-2.0), and issues and PRs are
  disabled. The store app is 1.6.4.
- **Their server refuses the published code.** `POST https://api.zkpassport.id/api/versions` answers app
  1.3.0 with `needToUpdate: true, requiredVersion "1.6.0"`, and supports only SDK 0.14.2–0.15.7 for it. The current SDK is
  0.22. So the published source cannot produce an app that works today
  ([zkpassport-packages#490](https://github.com/zkpassport/zkpassport-packages/issues/490)).
- **Play Store:** 1.9★ from 86 ratings, 10K+ downloads. Recurring complaints: the NFC chip read fails, national ID
  cards fail, "update your certificate registry", heavy (300 MB, hot CPU), and face match needs Google Play
  Integrity, so it can't run on GrapheneOS.
- **What the 1.3.0 source sends off the phone**, read from the code:
  - always: the site domain, request id, status and timing to `dashboard-api.zkpassport.id/public/activity`;
  - with opt-in consent: a device UUID, phone model, nationality, issuing country, document type, issue and expiry
    dates, and a redacted SOD to `api.zkpassport.id/api/report`;
  - large circuits are proven on `cloud-prover.zkpassport.id`, with the passport fields zeroed out.
  - Raw passport data (name, number, birth date, photo) is not sent.
- **Chip presence isn't proven.** As far as we can tell from the public code, their proofs rely on passive
  authentication: they check the state's signature over the chip data. Active Authentication appears in the iOS NFC
  reader, not in the circuits. Proofs of that kind can be made by anyone holding a copy of the chip data (DG1, DG2,
  SOD), unless something else, such as face match, ties them to the holder. **This product must close that gap: see R5.**

**Self** ([self.xyz](https://self.xyz)): its own app is well rated (4.1★). New integrations go through a paid managed
service that verifies on Self's servers or on Celo. That doesn't fit an IC-native, self-hosted design.

**Conclusion:** no existing app is open source in practice, reproducible, and IC-native. We build our own, reusing
open circuits and code where the licence allows: ZKPassport is Apache-2.0, Rarimo is MIT.

## 3. What we learned building ZKPassport's app ourselves (28 Nov 2026)

We built `zkpassport/mobile-app@c52f5ef` for Android, arm64-v8a only, inside a sandbox. It built, and the server
refused it (section 2). Traps worth knowing:

- **Their pipeline** (`scripts/eas-preinstall.sh` + `scripts/build-android-release.sh`):
  - two Rust crates (`modules/facematch/rust`, `modules/dg2-crop/rust`) cross-compiled with the NDK;
  - the ONNX Runtime 1.22.0 AAR from Maven Central;
  - SRS and face models downloaded from `cdn.zkpassport.id`;
  - Play asset packs (`proving_artifacts`, `facematch_models`);
  - `gradlew app:bundleRelease`, then `bundletool build-apks --mode=universal`.
- **JitPack is not reproducible.** `com.github.adaptech-cz.Tesseract4Android:tesseract4android-openmp:4.9.0` no
  longer resolves, because JitPack's rebuild failed on 2026-10-20 (the NDK lacks `AndroidNdkModules`). The
  maintainers' documented name `cz.adaptech.tesseract4android:tesseract4android-openmp:4.9.0` still works. The
  prover itself also comes from JitPack as a prebuilt (`com.github.madztheo:noir_android`). **Rule: no JitPack in
  our build.**
- **Unpinned Rust dependencies.** `modules/dg2-crop/rust` has no `Cargo.lock`, so its dependencies float.
- **A hidden SDK requirement.** One module hardcodes `compileSdkVersion 34`, so Gradle tries to download platform 34
  mid-build.
- **The SRS checks out.** `srs_21.local` (sha256 `7d368f93…6996`, 134,217,940 bytes) is an 8-byte header, then 2^21
  BN254 G1 points that are byte-identical to the first 2^21 points of Aztec's ceremony CRS
  (`https://crs.aztec.network/g1.dat`), then a trailer containing Aztec's `g2.dat`. Any SRS we ship must be checked
  the same way, in CI.
- **Size.** The universal APK is 488 MB: a 174 MB face model, the 134 MB SRS, a 23 MB prover, 20 MB of OpenCV and
  18 MB of ONNX Runtime. Without face match and OpenCV it can be far smaller.
- **Sandbox.** We ran every third-party build step (npm, Gradle, cargo) inside `bwrap`:
  - the home directory, `/run` (ssh and gpg agents, pcscd) and `/tmp` hidden;
  - only the build folder writable;
  - the toolchains read-only;
  - a cleared environment;
  - a network of its own, empty (not the host's: its X11 and session-bus sockets are abstract unix sockets, which a
    shared network namespace hands to the build), and the downloads through a proxy that tunnels to a short list of
    hosts only (`tools/sandbox-net/README.md`).
  Do the same: a build pulls in roughly a thousand packages.

## 4. Why this is hard (plan for it from day one)

Every team in this space stumbled on the same problems. Most are not about code. Treat each as a risk with an owner
and a measurement.

1. **Documents vary a lot.**
   - ICAO 9303 leaves room for variation: BAC or PACE, RSA (PKCS#1 v1.5 and PSS, 2048–4096 bits) or ECDSA on NIST
     and Brainpool curves, SHA-1 to SHA-512, several LDS versions, and passports, ID cards and residence permits.
   - Some national ID cards also protect data groups behind Extended Access Control.
   - Most failures in other apps come from here.
   - *Plan:* keep a coverage matrix from phase 0 (country × document type × algorithms × result). Start with a small
     target set and grow it with evidence.
2. **The trust anchors are the hardest ongoing job.**
   - There is no free, complete source of country signing certificates (CSCA). ICAO's PKD is a paid membership.
     National master lists, such as the one Germany's BSI publishes, are partial and overlap.
   - Certificates rotate and expire, and missing ones break users silently ("update your certificate registry").
   - *Plan:* record the provenance of every certificate. Run the update script (R16) on a schedule.
   - Collect failures without telemetry (R2): an explicit, user-initiated report that shows its exact content first,
     or a public issue template. Never automatic.
3. **Proving is heavy for phones.**
   - Checking an RSA-4096 signature and hashing large data groups inside a ZK circuit costs millions of constraints.
     Others gave in and moved work to cloud provers (R8 forbids that).
   - *Plan:* use split circuits (CSCA→DSC, DSC→SOD, SOD→DG, disclosure). Prove the document-level parts once per
     document and cache them on the phone, encrypted (R1), so each request only needs a small disclosure proof.
     Phase 0 numbers decide.
4. **Phones vary.**
   - NFC antennas sit in different places, chips time out ("lost connection to chip"), some phones handle extended
     APDUs badly, and Android is fragmented.
   - *Plan:* write retry logic and guidance on where to hold the document, and keep a device test matrix including a
     GrapheneOS phone.
5. **Proving the chip is present is subtle.**
   - The AA public key (DG15) and the CA key (DG14) are unique per chip. Revealing them to the canister would
     identify the person.
   - So AA/CA must be checked inside the proof, or in a way that reveals nothing linkable. The AA challenge must be
     bound to the request nonce (R4), so the signature is fresh.
   - Many documents support neither. The result must say so (R5).
6. **It's hard to keep going.**
   - Other teams closed up or pivoted when their funding model changed: Rarimo shut its chain down, Self moved to
     paid credits, and ZKPassport was acquired. Reproducible, fully open software earns nothing, so it has to be
     cheap to maintain.
   - *Plan:* no server (R18), trust anchors governed in the canister (R16), and maintenance tasks written down in
     `docs/MAINTENANCE.md` (certificate updates, circuit updates, NDK/SDK bumps).
7. **Government e-IDs are coming.** The EU Digital Identity Wallet and the Swiss e-ID may cover much of this
   need. *Plan:* keep the canister API provider-agnostic, so another credential type can be added later as a second
   verifier without changing callers.

## 5. Requirements

### Security and privacy (must)

- **R1 Data stays on the phone.** MRZ, DG1, DG2 (photo), SOD and any other chip data never leave the device. Store
  nothing unless the user opts in. If stored, encrypt it with an Android Keystore key, and allow deleting it in one tap.
  - *What the app may store (maintainer's decision, 29 Nov 2026):* a list of documents the user chose to remember
    ("My documents"), several if the user wants. For each: what skips registering it again (the leaf salt, the
    private nullifier and a hash by which its chip is recognised), a nickname the user chooses, the issuing country,
    the expiry date and the last three characters of the document number.
  - What is personal is opt-in on top of that: the holder's name is stored and shown only while the user has "Show
    name" on for that document, and turning it off deletes it. DG1 itself, the full document number and the date of
    birth are not stored. **One exception, which the user has to turn on per document, changes both sentences**
    (answering without the chip, below): while that switch is on, DG1 is stored, and in it the name, the full number
    and the date of birth, whatever "Show name" says. Turning "Show name" off then deletes the name that is shown, not
    the one inside DG1, which goes only when "Answer without the chip" is turned off or the document is deleted.
  - *The key that opens the chip (maintainer's decision, 29 Nov 2026):* so that a remembered document is read again
    without the camera and without typing, the app also stores, for each document, the **derived access key**: the
    SHA-1 over the document number, the date of birth and the expiry date with their check digits (ICAO Doc 9303
    part 11: the key of PACE, whose first 16 bytes are the seed of BAC), and the CAN of an ID card if one was used. The
    number and the dates cannot be read back from it, but it opens that chip for whoever holds it, so it is kept
    like the rest: sealed with the same Keystore key behind the screen lock, never shown, copied or sent, and deleted
    at once when the user turns off the per-document switch "Remember how to open the chip" (on by default for a
    document the user remembers) or deletes the document. That is said of the key. A document whose "Answer without
    the chip" switch is on (below) keeps the number and the dates themselves, in DG1, whether the key is kept or not:
    turning the key's switch off deletes the key, and they go only with the other switch.
  - *The photo (maintainer's decision, 29 Nov 2026, the "middle path"):* off by default. For a document whose "Show
    photo" switch the user turned on, a small picture made from DG2 (see R9) is stored in the same sealed record, shown
    in My documents only (the list and the document's own screen), and deleted at once when the switch is turned off,
    when the document is deleted and when everything is.
  - *Answering without the chip (maintainer's decision, 29-30 Nov 2026):* off by default, per document. For a document
    whose switch "Answer without the chip" the user turned on ("Answer requests that don't need the chip without holding
    the passport to the phone"), the app also stores what a request proof is made from: **DG1** (the machine readable
    zone: name, document number, nationality, date of birth, expiry) and **DG15** (the chip's public key, if the document
    has one). This is the one case in which DG1 is stored. It is kept in the same sealed record behind the screen lock,
    shown nowhere, never copied or sent (it enters a proof as a private input, exactly as when it is read from the
    chip), and deleted at once when the user turns the switch off or deletes the document. The SOD is never stored, so
    nothing that could register the document is on the phone.
    - It is used only for a request that does not require fresh chip authentication (mask bit 8), only for a document
      that is registered already, and only after a screen that says the chip will not be read and what the result will
      therefore say. The result says `aa_skipped` (the document has DG15) or `none_unsupported` (it has none), as for
      any proof that does not use the chip's signature (protocol section 4).
    - What it costs: whoever can unlock the phone and My documents can answer such requests as that document, without
      the passport. A requester for whom that is not enough asks for the chip itself (bit 8), which stored data cannot give.
  - All of it stays on the phone, encrypted with an Android Keystore key that works only after the user authenticated
    to the device (fingerprint or screen lock). Opening the list asks for that. Each document can be deleted, and all
    of them at once.
  - The photo is stored only as that small picture, only for a document whose "Show photo" switch is on, and only in
    the sealed record. It is never sent, never part of a proof or a request, and never in the technical details the
    user can copy, in a log, on the clipboard, in a cache or in a backup.
- **R2 No telemetry.** No analytics, crash reporting, install-referrer or "anonymous metadata". The app talks only to
  IC boundary nodes, for the target canister. Enforce this with a test that fails on any other host.
- **R3 No Google dependencies.** No Play Services, Play Integrity, ML Kit or Firebase. The app must work on
  GrapheneOS and other de-Googled phones.
- **R4 Binding.** A proof is bound to the canister id, the service scope, a one-time request nonce, the requester
  principal named in the request, and an expiry. A proof can't be replayed for another request or canister.
- **R5 Chip presence and uniqueness.**
  - Use Active Authentication (AA) and/or Chip Authentication (CA) when the chip supports it, so a copy of the chip
    data is not enough. Research how to bring AA/CA into the proven statement, or attest it soundly. The proof result
    reports which one was used.
  - Each document yields one identifier per scope (nullifier). Identifiers can't be linked across scopes.
  - Document the leaked-chip-data replay risk for documents without AA/CA.
- **R6 Consent.** Disclose only what the request asks for and the user approves on screen. Show the requester and
  the request in plain words. The user can decline.
- **R7 Permissions.** Only NFC, INTERNET and CAMERA. The camera reads the MRZ and request QR codes, only while those
  screens are shown (QR codes: maintainer's decision, 29 Nov 2026). Manual MRZ entry must work without the camera.
- **R8 On-device proving only.** No cloud prover. Target: a mid-range phone with 4 GB RAM proves within about 60 s.
  Validate this in phase 0, and choose the circuits accordingly.
- **R9 No face match or biometrics** in this version. DG2 is read only for a document whose "Show photo" switch the
  user turned on (maintainer's decision, 29 Nov 2026; before it the app never read DG2): at "Add a passport" if the
  user asked for it there, or at the next chip read of that document, which the screen says. The question to the chip is
  decided by the document the user *chose* (or is adding), not by the one held to the phone: if the user chose document A
  but holds another passport, that chip is asked for DG2 too. It is checked against the SOD like the other data groups;
  it is decoded in memory (JPEG by the system, JPEG 2000 by OpenJPEG built from source, R12) and kept only if the chip is
  a remembered document with its own switch on and no photo yet, and then only as a small picture in the sealed record on
  the phone, never sent; otherwise it is dropped unused. The app compares no face with anything.

### Reproducible builds and supply chain (must)

- **R10 Bit-for-bit.** From a git tag, the APK is identical apart from the APK signing block. Check this with
  `apksigcopier compare` and/or `diffoscope`. Third parties can run it with one documented command.
- **R11 Pinned build environment.**
  - Build in a container image pinned by digest: JDK, SDK, NDK, CMake, Rust and Node versions all fixed.
  - CI builds twice, on independent runners, and compares.
- **R12 Everything from source.** Native libraries (prover, OCR, any crypto) are built from source in the pipeline.
  No prebuilt binaries in the repo, except data with checked provenance such as the SRS (section 3).
- **R13 Pinned dependencies with checksums.**
  - Gradle dependency verification (`verification-metadata.xml`), a lockfile for any JS, and a `Cargo.lock` for every
    crate.
  - No dynamic versions and no JitPack.
  - Downloads in the build have hashes.
- **R14 Releases.**
  - GitHub Releases only, for now.
  - Each release has the APK, a `SHA256SUMS` file and an SBOM.
  - The release signing key is the maintainer's, on a hardware key. **You never generate or hold it.** Prepare
    a draft release with a test-signed APK and checksums. The maintainer signs the APK (apksigner supports PKCS#11)
    and adds a detached signature to the checksums file, then publishes.

### Canister (must)

- **R15 Verification on the IC.** The proof is verified inside a canister: no EVM chain, no external verifier, no
  HTTPS outcall to a verification API.
- **R16 Governed trust anchors.**
  - The CSCA certificates and circuit verification keys live in the canister.
  - They change only through a documented path: controller-signed updates for now, designed so a governance
    canister can take over later.
  - Every change is logged and queryable.
  - The CSCA update process is a reproducible script: fetch the national/ICAO master lists, verify their CMS
    signatures, diff, and produce a proposal file. It runs in CI (GitHub Actions), not on a server.
- **R17 Basilisk preferred.** Write the canister in [Basilisk](https://github.com/smart-social-contracts/basilisk)
  (our Python CDK, CPython 3.13 on Wasm) if the cost is acceptable.
  - Pairing and polynomial-commitment maths in CPython-on-Wasm may exceed the per-message instruction limit or cost
    too much. Measure it in phase 0.
  - Expected outcome: Basilisk for the API, registries and nullifiers, plus a small Rust verifier, as a separate
    canister or linked in if Basilisk allows. Decide with numbers: instructions and cycles per verification.
  - **Replaced on 29 Nov 2026 by the maintainer's decision:** one Rust canister does both
    ([docs/decisions/0002-one-rust-canister.md](docs/decisions/0002-one-rust-canister.md)). Phase 1 was built as R17
    expected (a Basilisk registry and a Rust verifier) and measured; the numbers are in that decision.

### No server

- **R18 No server of our own.**
  - The phone talks to the canister directly.
  - Builds and certificate updates run in GitHub Actions.
  - Releases live on GitHub.
  - If you find a hard need for a server, stop and ask the maintainer before adding one.

### Licensing and naming (must)

- **R19 Licence.** Apache-2.0 for our code. Keep the upstream licence texts and notices of anything we fork (`NOTICE`).
- **R20 Our own identity.** Don't use the names, logos, endpoints or `applicationId`s of ZKPassport, Rarimo or Self,
  in the app or in docs, except as factual references. Use our own `applicationId` and branding. The product name
  is open: propose one.

## 6. Architecture sketch

Change it if you have reasons, and write them down.

```
Requester (any IC app or web page)          Canister(s) on the IC                        Android app
-----------------------------------         ---------------------                        -----------
create_request(scope, query, expiry) ─────> stores request {nonce, requester, query}
shows QR {canister id, request id} .......................................................> scans QR
                                            request_info(id) <─────────────────────────── query: what is asked
                                                                                            user approves
                                                                                            MRZ (OCR/manual)
                                                                                            NFC: BAC/PACE,
                                                                                            passive auth, AA/CA
                                                                                            prove on device
                                            submit_proof(id, proof, public inputs) <────── update call
                                            verify against CSCA root + vkeys,
                                            check binding (R4), record nullifier
polls result(id) ─────────────────────────> Verified {nullifier, disclosed facts, chip_auth, at}
```

- The app submits as an anonymous principal. The binding comes from the request (R4), not from the caller.
- Candid sketch, to refine:
  - `create_request`
  - `request_info` (query)
  - `submit_proof`
  - `result` (query)
  - `registry_root` / `vkeys` (query)
  - admin: `propose_registry_update` / `apply_registry_update`
- **Proof stack: choose in phase 0.** Candidates:
  - ZKPassport's Noir/UltraHonk circuits (Apache-2.0; broad document coverage; heavier to verify);
  - Rarimo's Circom/Groth16 circuits (MIT; cheap to verify; older);
  - something else, with reasons.
- **App stack: choose in phase 0, weighing reproducibility first.**
  - A native Kotlin app is easier to make reproducible than React Native/Expo/Hermes.
  - Forking `zkpassport/mobile-app@c52f5ef` saves NFC/MRZ work but brings that stack.
  - JMRTD (LGPL) is the classic Java ICAO 9303 library. Check its licence fit.

## 7. Phases and gates

**Phase 0: decide with numbers.** Deliver `docs/decisions/0001-stack.md` and the spike code. **Stop and report to the
maintainer before phase 1.**
- On-device proving time and peak RAM on a mid-range arm64 phone, per candidate proof stack.
- Canister verification cost per candidate: instructions and cycles, Basilisk vs Rust, measured in PocketIC.
- Document and signature-algorithm coverage: which countries and passports work.
- How to include AA/CA (R5).
- App stack choice and the reproducibility plan.

**Phase 1: canister.**
- Verify API, registries, nullifiers and binding.
- Synthetic test passports: a test CSCA, a test document signer and generated SODs, producing proofs that are verified
  in PocketIC.
- Property tests for binding and replay rejection.

**Phase 2: Android app MVP.**
- MRZ (manual and OCR), NFC (BAC and PACE), passive auth, AA/CA, proving, submission and the consent screen.
- Tests run on recorded synthetic chip dumps.
- The maintainer does the first real-passport test.

**Phase 3: reproducible pipeline and `v0.1.0`.**
- Container build, a double build in CI with comparison, the rebuild instructions, an SBOM.
- A draft release for the maintainer to sign.

**Phase 4: hardening.**
- `THREAT_MODEL.md` and `SECURITY.md`.
- Fuzzing of the ASN.1, SOD and DG parsers and the proof decoding.
- A scope document for an external audit.

**Definition of done for v0.1.0:**
- A third party rebuilds the release APK bit-for-bit from the tag with one command.
- The app proves "nationality" and "age ≥ N" for a real passport on a 4 GB phone without network calls other
  than the target canister.
- The canister verifies the proof and rejects a replayed or rebound one.
- Trust-anchor updates go through the logged path.
- No requirement R1–R20 is open without a written, maintainer-accepted exception.

## 8. How to work

- Work in this repository on branches with PRs. You may merge your own PRs once CI passes. Releases stay drafts.
- **Only the maintainer decides on:**
  - signing and publishing releases;
  - any IC **mainnet** deployment or cycles spending;
  - any money spent, accounts opened, or server added;
  - the product name and branding;
  - public statements.
  Use local PocketIC / a local IC network for everything else.
- Never commit secrets. Never put real passport data in the repo, CI logs, issues or screenshots. Test vectors are
  synthetic.
- Never present synthetic or test-mode results as a real verification, in docs, screenshots or demos.
- Build third-party code in a sandbox (section 3).
- Keep `docs/STATUS.md` current: what's done, what's next, open questions. Keep reports short and lead with
  measurements.

## 9. References

- ICAO Doc 9303 (machine-readable travel documents), parts 10–12: LDS, PKI, security mechanisms (BAC, PACE, AA, CA).
- ZKPassport:
  - [`circuits`](https://github.com/zkpassport/circuits) (Apache-2.0);
  - [`zkpassport-packages`](https://github.com/zkpassport/zkpassport-packages) (SDK, utils; `ZKPassportVerifier.json`);
  - [`mobile-app@c52f5ef`](https://github.com/zkpassport/mobile-app/tree/c52f5ef1c4c29ce3fd7e46c6dd25d172a1f1cb0e);
  - [docs](https://docs.zkpassport.id).
- Rarimo:
  - [`passport-zk-circuits`](https://github.com/rarimo/passport-zk-circuits);
  - [`rarime-rn-sdk`](https://github.com/rarimo/rarime-rn-sdk);
  - [`verificator-svc`](https://github.com/rarimo/verificator-svc);
  - [docs](https://docs.rarimo.com).
- Aztec CRS: `https://crs.aztec.network/g1.dat`, `g2.dat`.
- [Basilisk](https://github.com/smart-social-contracts/basilisk); IC docs on
  [instruction limits](https://internetcomputer.org/docs/building-apps/canister-management/resource-limits) and cycles
  costs.
- Reproducible Android builds: [reproducible-builds.org](https://reproducible-builds.org),
  F-Droid's reproducible-builds docs, `apksigcopier`, `diffoscope`.
