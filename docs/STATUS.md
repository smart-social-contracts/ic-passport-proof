# Status

_Updated 1 Dec 2026._

**In one line:** every part of v0.1.0 is built and tested in CI with synthetic passports, end to end on one machine
and reproducibly; a first real passport was verified from a real phone against a local test IC; and the registry runs
on the IC mainnet, controlled by the maintainer's hardware key only. What's missing: more phones and documents, a first
proof against mainnet (its requester list is still empty), and what needs the maintainer (signing, the name).

## Done

**Phase 0: decide with numbers.** The decision is [decisions/0001-stack.md](decisions/0001-stack.md). Measurements:
[canister verification cost](../spikes/canister-verify/RESULTS.md), [proving cost](../spikes/proving/RESULTS.md),
[document coverage](phase0/coverage.md), [chip authentication](phase0/aa-ca.md), [app stack](phase0/app-stack.md).

**Phase 1: canisters and circuits.**
- **Circuits:** 48 Noir circuits ([circuits/](../circuits/README.md), [PUBLIC_INPUTS](../circuits/PUBLIC_INPUTS.md),
  [BENCHMARKS](../circuits/BENCHMARKS.md)):
  - registration: 15 CSCA→DSC, 13 DSC→SOD, 16 data-group hash circuits (one for every pair of hashes of the data
    groups and of the eContent), covering RSA 2048–4096 (PKCS#1 v1.5, PSS, e = 65537 and 3), NIST P-256/384/521,
    brainpool P-256/384/512, and SHA-1/256/384/512;
  - requests: without AA, with RSA AA (1024–2048 bits), and with ECDSA AA (P-256, brainpoolP256r1).
- **Proving cost:** requests take 0.7 s without AA and about 2.3–3.8 s with RSA AA on a laptop. Registration takes
  9–15 s on a CI runner. The largest circuit needs 2^20 gates and about 1 GB of RAM.
- **Toolchain:** nargo 1.0.0 + bb 5.2.1, pinned and checked against the verifier in CI.
- **Three independent soundness reviews** ([first](reviews/circuits-2026-11-29.md),
  [second](reviews/circuits-2026-11-29-b.md), [third](reviews/circuits-2026-11-29-c.md)), backed by executed probes.
  The first found one medium issue, a prover-chosen CSCA exponent, now fixed. The second and third (the mixed-hash
  `reg_dg` circuits) approved with no soundness defect.
- **The canister** ([canisters/](../canisters/README.md)): one Rust canister
  ([decision 0002](decisions/0002-one-rust-canister.md); until 29 Nov 2026 a Basilisk registry and a Rust verifier):
  - requests, the document tree, nullifiers, trust anchors, and a change log for governed updates;
  - the verification of the proofs, inside the same call;
  - all state in stable memory, kept across upgrades (tested for every kind of state);
  - `scripts/deploy.sh`: a whole deployment by a temporary setup identity, for a final controller that signs once.
  - **Who may use a registry:** requests only from a list of requesters that the controllers keep (a fresh install
    lists none), registrations only for an open request of a listed requester (3 per request), every change in the
    change log. Calls that no method would act on are turned away before they cost anything (`inspect_message`):
    strangers' calls to the controllers' methods, proofs that fail a check, oversized arguments, file chunks that are not
    the manifest's. The app answers only the registry ids committed in its source, so another project can run its own copy.
  - **A return link:** a request may carry an `https://` address (`return_url`) that the app can offer to open after a
    verified answer. It is not bound to the proof, and the app shows its host.
  - **Tests:** 88 host tests, which hold the Rust code to the values of crypto-py, of the circuits and of the
    Python registry it replaces, and 38 PocketIC tests, including **end to end with real proofs** (a 39th, which
    uploads the app's 98 real files, runs when `IPP_FILES_DIR` is set).
  - **Costs:** a registration is about 0.75B cycles (~$0.0010), a request about 0.23B (~$0.0003). As two canisters
    they were 1.0–1.15B and 0.3B.
- **Trust anchors:** `tools/csca-update` builds proposals from four free official master lists (DE, NL, IT, SE),
  verifying their signatures, in CI every week. It finds 706 CSCAs from 138 issuers, of which 699 have a circuit;
  7 are refused because their exponent is neither 3 nor 65537 (NG, IR, SN).

**Phase 2: the Android app** ([app/](../app/README.md)). Native Kotlin.
- **Chip and MRZ:** JMRTD for PACE/BAC, reading DG1, DG14, DG15 and the SOD, and Active Authentication. DG2, the photo, only for a document whose "Show photo" switch
  the user turned on (R9): decoded on the phone (JPEG 2000 by OpenJPEG, built from source), kept only in the sealed record.
  The MRZ comes from the camera (Tesseract built from source) or manual entry.
- **IC client:** our own, with certified calls and a BLS check.
- **Proof flow:** a plain-words consent screen; circuit selection from the document's algorithms, with a named
  refusal when none fits; witness inputs for all 48 circuits, equal byte for byte to the Python reference for 30
  synthetic profiles; an optional, Keystore-encrypted opening store.
- **Prover:** built from source with the NDK, and reproducible ([app/prover-native](../app/prover-native/README.md)).
- **Policy tests** enforce R2 (hosts), R3 (no Google), R7 (permissions) and R12 (only native libraries we built).
- **Size:** the APK is 103.9 MiB: the 2^20 SRS 64.0 MiB, the prover 18.8 MiB, MRZ OCR 17.9 MiB, the rest 3.2 MiB
  ([RELEASING](RELEASING.md)). The 48 compiled circuits (109 MiB; 76.5 MiB of the APK before) are no longer in it: the
  app downloads the ones a document needs from the registry, with others so that the download says less about the
  document, and holds every file to sha256 pins in its code ([app/README.md](../app/README.md), "Circuit files"). The
  draft release below is from before that (156.8 MiB, with 36 circuits).
- **A return link:** after a verified answer the app offers to open the link a request names, showing its host.
- **Answering without the chip:** a remembered document can, if the user turns it on for that document, answer the
  requests that do not need the chip's own proof from what the phone keeps of it (DG1 and DG15, sealed with the rest,
  deleted when the switch is turned off). A screen says first that the chip will not be read; the result says
  `aa_skipped` or `none_unsupported`.

**Phase 3: the reproducible pipeline** ([REBUILDING](REBUILDING.md), [RELEASING](RELEASING.md)).
- A Debian build container pinned by digest, with every toolchain pinned by sha256.
- `build/build-release.sh` builds everything from source.
- The double build in CI (two runner images, varied environment) gives byte-identical APKs.
- `build/rebuild.sh <tag> [apk]` is the one-command third-party check.
- The release carries SHA256SUMS, an SBOM and the LGPL source bundle.
- A **draft** release `v0.1.0-rc.1` exists, not published and with no tag. It holds the unsigned APK
  (sha256 `2b89f108…2723`), a *test-signed* copy, the SBOM, the LGPL bundle and SHA256SUMS. It was built twice, on
  ubuntu-24.04 and ubuntu-22.04 (other uid, locale, time zone, umask, CPU count and paths), with byte-identical
  outputs (run 46232841442, main@8596723).

**Whole system on one machine** (PR #39, not merged, see question 1 below):
- the requester CLI, then a local IC, then the app's real core with the phone's prover built for x86-64, then the
  result;
- both synthetic profiles in 13–19 s;
- replay and rebinding refused.

It found one real app bug (CBOR in query replies), fixed in #41.

**First test on a phone with a real passport** (29 Nov 2026):
- One Android phone (Pixel 9a) running a debug build, against a local IC on a laptop (`deploy-local.sh`, test mode)
  loaded with the 697 real CSCAs of the four master lists and all verification keys.
- The whole flow worked: request link, consent, MRZ by camera (and typed), NFC read of the chip, the three
  registration proofs and the request proof **on the phone**, verification on the canisters, and the requester reading
  a `Verified` result with the asked facts (nationality, age at least 18, not expired).
- It found five bugs, all fixed:
  - the camera preview was turned by 90° (#51);
  - the top bar hid the first line of each screen under Android 15's edge-to-edge drawing (#51);
  - debug builds were signed with a new key each time, so updating meant uninstalling (#51);
  - `deploy-local.sh` ignored `IPP_CSCA_PROPOSAL`, and a local IC shut down when idle or after the laptop slept
    (#48, #49, #50);
  - documents whose data-group hash differs from their eContent hash had no circuit (#52, reviewed in
    [reviews/circuits-2026-11-29-c.md](reviews/circuits-2026-11-29-c.md)).
- Not measured yet: proving times on the phone.

**On the IC mainnet** (30 Nov – 1 Dec 2026):
- The registry is `p7rgz-myaaa-aaaac-qhraa-cai`, in production mode. Its **only controller** is the maintainer's
  hardware key (`mfup5-tocv5-socli-7oh6w-j2w62-tbm5s-vmyic-aequu-35qtk-ulwo3-3qe`), which paid for it (4 ICP converted
  to cycles), created it, installed it and made every change itself (`scripts/deploy-hardware-key.sh`); no other key
  ever controlled it.
- It runs module `9b44f531…1ce0` (version 0.2.0), which `scripts/verify-module.sh` rebuilds from main and finds
  identical.
- It holds the 48 verification keys, the 697 trust anchors of the four master lists (`csca_root` `177d0463…9b02`) and
  the 98 files the app downloads (174 MB). Every chunk of every file, fetched back from the IC, matches the pins the
  app is built with.
- Its requester list is **empty** (a closed registry): nobody can create a request until the maintainer adds a
  requester (`add_requester`, signed by the hardware key).
- The release app answers this registry (`KnownRegistries.kt`).
- The deployment stopped twice and resumed where it stopped: once on a reply dfx printed with extra text around it
  (#69), once on a DNS failure in the middle of the upload (#70: reads and uploads are now retried).

## Not done

- **Only one phone and one passport so far.** Not yet tried on a real chip: Active Authentication, ID cards (CAN),
  other phones and Android versions, the Keystore store across app updates, and the proving times (R8). No proof has
  been sent to the mainnet registry yet.
- **Fuzzing** of the ASN.1, SOD, DG and proof parsers (phase 4), and a scope document for an external audit.
- **CSCA revocation (T9b):** removing a trust anchor doesn't yet invalidate documents already registered under it.
  Fix planned for v2: the leaf commits to its CSCA and requests prove it is still in the tree.
- **The exponent isn't in the trust-anchor leaf.** Using the e = 3 circuit for an e = 65537 CSCA, or the reverse, needs
  an e-th root modulo its modulus, which is believed hard. Committing e in the leaf (v2) would rule it out.
- **Algorithms still without a circuit:** brainpoolP224r1 and RSA-1024 DSCs, SHA-224, DSC certificates over 1200
  bytes, and a few CSCA families outside the target set (see circuits/README.md). AA with SHA-224/384/512 can only
  answer `aa_skipped`.
- **Hardening:** check-diagnostics should key on the call stack (second review, finding 1).
- **The mainnet registry has no requesters.** Its list is the maintainer's to fill (`add_requester`, signed by the
  hardware key; canisters/README.md, "What a deployer needs"). `inspect_message` drops refused calls to
  `create_request` and `register_document` only; `submit_proof` is checked by the method.
- **The circuit download has not run on a phone against the IC.** The files are on the mainnet registry and match the
  pins (fetched back through the IC's gateway); the app's own client has downloaded them from a local IC only.

## Open questions for the maintainer

1. **CodeQL alerts #1 and #2 on PR #39.** The requester CLI prints the facts the holder agreed to share, on the
   requester's own terminal. We believe both are false positives. Dismissing them is your call; then #39 can merge.
2. **R5 narrowed to AA.** Chip Authentication can't be shown to a third party, so the result reports only AA. Do you
   accept this in writing?
3. **QR codes.** Decided (30 Nov 2026): R7 was amended, and the app's camera also reads request QR codes.
4. **R12 and AndroidX.** No AndroidX library ships. `android.useAndroidX` is set only for one compile-time annotation.
   Is that fine?
5. **Product name and `applicationId`.** The working name is `ic-passport-proof`, with
   `org.smartsocialcontracts.passportproof.dev`.
6. **APK size and the 2^20 SRS.** Decided for the circuits (29-30 Nov 2026): they are downloaded. The SRS (64 MiB)
   still ships, because every proof needs all of it ([RELEASING](RELEASING.md)); say if it should be fetched too.
7. **CSCA revocation (T9b).** Is the v2 plan acceptable?
8. **NPKD retrieval limit.** While the tool was being built, npkd.nl was fetched about five times in an hour, against
   its once-a-day limit. The weekly CI job is within it.
9. **The release.** Sign `v0.1.0-rc.1` with your hardware key and publish, per [RELEASING](RELEASING.md), only after
   the first real-passport test.
