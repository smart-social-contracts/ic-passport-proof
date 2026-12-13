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
| `tesseract/`, `openjpeg/` | Native libraries built from source with the NDK: the MRZ reader's (Tesseract, Leptonica) and the photo decoder's (OpenJPEG, with its JNI function and the Java class that declares it). |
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

The build needs the prover library (`prover-native/out/jniLibs`, see "The prover") and fetches the SRS. It does not need
the compiled circuits: they are not in the APK (see "Circuit files").

**Which build a phone has:** "About and licences", "Version" shows the version and build number, the commit (and whether
the source held changes that are in no commit), the commit's date, debug or release, the registry the app answers and the
SHA-256 of the signing certificate, with a button that copies all of it (`BuildDetails`). Gradle asks git for the commit.
A release is built from an archive without `.git`, so `build/build-release.sh` passes it in. A debug build also shows when
it was really built. A release does not, since that would make every build of a commit different (R10).

Third-party build code (Gradle, AGP, plugins) should run in a sandbox: `tools/sandbox.sh tools/build.sh ...` runs it in
`bwrap` with the home directory, `/run` and `/tmp` hidden and only the build folder writable. It has no network of its
own either: Gradle reaches Maven Central, Google's Maven, GitHub and Aztec's CRS through a proxy that refuses every other
host (`tools/sandbox-net/hosts/app.txt`, [how it works and how to add a host](../tools/sandbox-net/README.md)).

After a dependency change, regenerate the checksums, read the diff, and commit it:

```
tools/build.sh --write-verification-metadata sha256 --continue :core:test :android:testDebugUnitTest assembleDebug assembleRelease
```

## IC client (`core/.../ic`)

Our own client, about 1,100 lines, for an anonymous caller (docs/phase0/app-stack.md, section 6):

| File | What |
|---|---|
| `Cbor.kt`, `Leb128.kt`, `Principal.kt` | CBOR (bounded; no floats; indefinite-length arrays and maps, as replicas send query replies), LEB128, principal text |
| `RequestId.kt` | the representation-independent hash; tested with the interface spec's example |
| `HashTree.kt`, `Certificate.kt`, `Bls.kt` | state tree, delegation and canister-range checks, BLS12-381 check with BouncyCastle |
| `IcAgent.kt` | `call` (certified, replicated: v4 then v3, polling `read_state` after a 202) and `query` (not certified) |
| `IcHttpTransport.kt` | the only class that opens a connection; refuses other hosts, never follows redirects |
| `Candid.kt` | encoder for the types the app sends, decoder driven by the message's own type table (it reads past a function type, which the registry's `HttpResponse` has, and takes no function value) |

Rules for callers: anything the app shows the user or acts on (`request_info`, `submit_proof`) goes through
`IcAgent.call`, so a boundary node cannot change it. `IcAgent.query` is for data that something else pins: the document
tree's `leaves`, which the proof pins (a wrong answer only makes the proof fail), and the circuit files, which the
sha256 built into the app pins (a wrong answer is not used). The mainnet root key is hard-coded in `RootKey`; a local
replica's key is passed in explicitly. The certificate check is tested on a real mainnet certificate (2022) with a
delegation, and on every bit-flipped variant of it.

## Request intake, consent and MRZ

- `protocol/Protocol.kt` computes `scope_id`, `query_hash`, `binding` and the 8-byte AA challenge exactly as protocol
  section 3 says (tested against an independent Python computation). `RequestInfo` recomputes them from the request's
  own fields and refuses the request if the registry's values differ, so the proof is bound to what the user approved.
- The request comes from `RegistryClient.requestInfo`, a replicated call with a verified certificate. The consent
  screen (`Consent`) shows the requester principal and the canister id, the label the requester chose (marked as
  theirs), one plain sentence per mask bit, what the chip check means for this request (whether the request needs the
  chip to show that it is really there, and what that is), the expiry, and Approve or Decline. A request with a mask bit
  the app does not know, an expired request, or one that is no longer open cannot be approved.
- A request reaches the app as a link the system opens, as a link pasted on the home screen, or through "Scan a
  request", which reads the link's QR code with the camera (see "Scanning a request"). All three end in
  `RequestRef.parse`.
- **Only known registries.** A link names the registry canister it is for, and the app would prove a passport fact to
  whichever canister that is, so `RegistryPolicy` checks it before anything is asked: the canister id must be in
  `core/.../KnownRegistries.kt`, a committed list (so every build of a tag is the same). It holds the registry on the
  IC mainnet, `p7rgz-myaaa-aaaac-qhraa-cai`; a fork puts its own there. For a registry that is not in the list the app
  says which one it refused, and with the list empty it says "No registry is configured in this version of the app". The consent screen still shows the canister
  id. The check runs on the app's side only; the registry has its own rules for who may ask (canisters/README.md).
- The proof flow registers a document **for the request it is answering** (`register_document(request_id, proofs)`),
  because the registry takes a registration only for an open request of an allowed requester, and 3 per request.
- `mrz/` validates the document number, dates and optional check digits typed by hand, and parses typed MRZ lines of
  passports, two-line and three-line cards with every check digit (`MrzParser`). OCR will produce the same text lines.
  The CAN is for ID cards.
- Debug builds only: `adb shell am start -a android.intent.action.VIEW -d 'ipp://request?c=...&r=...' --es ic_host http://localhost:4943 --es ic_root_key <hex DER root key>`
  points the app at a local replica. Release builds ignore both extras. With the extras a debug build accepts the
  registry named in the link whatever the list says, because a local replica's canister ids are made on the spot.
  Without them a debug build is pinned like a release build. The registry must allow the requester that made the link
  (`IPP_REQUESTERS` of `canisters/scripts/deploy-local.sh`), and it must hold the circuit files, which the app downloads
  from it (`IPP_FILES_DIR` of the same script): without them the app says that the registry does not offer the files.

## Reading the chip (`core/.../chip`, `android/.../nfc`)

JMRTD 0.8.10, scuba 0.1.0 and BouncyCastle, unmodified, from Maven Central (LGPL notices and texts are in the app, under
"About and licences", and in `NOTICE`).

- `ChipReader` is the seam: `NfcChipReader` reads a real chip, the tests replay a synthetic one. It returns `ChipData`:
  the raw EF.COM, EF.SOD, EF.DG1 and, if the SOD lists it, EF.DG15 with EF.DG14 (which names the hash of an ECDSA key),
  plus the chip's Active Authentication answer. DG2, the photo, is read only when the caller asks for it, which the app does
  only for a document whose "Show photo" switch the user turned on (R9; see "The photo").
- What opens the chip is a `ChipAccessKey`, not the typed fields (`MrzKey.accessKey()` derives it): the MRZ password K,
  SHA-1 over the document number, the date of birth and the expiry date, each with its check digit (ICAO Doc 9303 part
  11; 20 bytes), and the CAN if there is one. PACE takes K whole (`PACEKeySpec(K, MRZ_PACE_KEY_REFERENCE)`) or the CAN.
  BAC takes K's first 16 bytes as its seed K_seed and derives K_ENC and K_MAC from it (`ChipAccessKey.bacKeys`, with
  JMRTD's `Util.deriveKey`, as `BACProtocol.doBAC` does). `PassportService.doBAC(AccessKeySpec)` cannot be used: it
  accepts only a `BACKeySpec`, which is made of the number and the dates, so the app calls the form that takes the two
  keys. `ChipAccessKeyTest` checks that the PACE spec equals the one JMRTD builds from the fields, the BAC keys equal
  the ones it derives from them, and the seed against ICAO's worked example; `NfcChipReaderTest` runs BAC against a
  scripted chip that checks what the reader sends (GET CHALLENGE, then EXTERNAL AUTHENTICATE with the chip's challenge
  under K_ENC and the right MAC under K_MAC), from typed details and from a kept key alike. This is what a remembered
  document keeps (see "What the phone keeps").
- One attempt (`JmrtdChipReader`): PACE with the CAN or the MRZ if EF.CardAccess offers it, else BAC (also if PACE fails
  for a reason other than a lost link); EF.COM, EF.SOD, EF.DG1; EF.DG15 and `INTERNAL AUTHENTICATE` with the request's
  8-byte challenge if the SOD lists DG15; then, only if asked, EF.DG2 (`withPhoto`). A chip that has DG15 but does not
  answer gives `ActiveAuthOutcome.Failed`, so the proof can say `aa_skipped` instead of silently dropping to
  `none_unsupported`. A document that lists no DG2, or a chip that will not give it, gives `PhotoOutcome.Failed` and the
  rest of the read stands; a lost link or a timeout during DG2 fails the read like anywhere else, so that the retries apply.
- Retries (`NfcChipReader`, `RetryPolicy`): failures that holding the document still can fix (lost link, timeout) repeat
  the whole session up to three times with a longer transceive timeout (8, 12, 16 s, at most 20) and smaller reads
  (224, 160, 112 bytes). A refused key (`ACCESS_DENIED`) is never retried. The numbers follow the field-tested policy of
  the Apache-2.0 NFC module of the app the maintainers examined in phase 0; no code was copied (see `NOTICE`).
- `ChipChecks` runs on the phone before any proof: the data groups (DG2 too, if it was read) must match the SOD's hashes, and the AA answer must
  verify under the DG15 key (`ActiveAuthVerifier`: ISO 9796-2 scheme 1 for RSA, plain r||s ECDSA). The certificate
  chain from the state's CSCA to the SOD is checked inside the proof, not here.
- The screen shows where to hold the document and says what is happening (unlocking, reading, authenticating, a
  retry). On Android 14 and later `NfcAdapter.getNfcAntennaInfo()` gives the phone's size and its antenna's place, and
  the drawing shows this phone with a mark at that place (`AntennaSpot`, `NfcGuideView`); a phone that does not say, as
  many do not, and every older one get a general drawing with the passport at the middle of the back. The display stays
  on while the app listens (`FLAG_KEEP_SCREEN_ON`, cleared when another screen is shown; the same while proving). When
  the read fails the screen says so with the hint that fits the `ChipFailure` (moved away too early, answered too
  slowly, wrong details, not a document) and offers "Try again"; for wrong details it offers "Check the details"
  instead, because the same details cannot work. Reader mode is used, with no NDEF check and a longer presence-check
  delay.
- R8 keeps BouncyCastle, JMRTD and scuba whole: BouncyCastle loads its algorithms by class name, which a shrinker cannot
  see, and this cannot be tested on the JVM. The release APK is about 2.7 MB without the prover.

Tested on the JVM only: AA against BouncyCastle's independent ISO 9796-2 signer (SHA-1 and SHA-256 trailers) and ECDSA
(NIST and Brainpool); the retry policy; the JMRTD flow against cards that refuse everything or lose the link. **Not
tested on a real chip or phone** (none was available): PACE, BAC, extended-length reads and the NFC screen need the first
real passport test.

## Proving (`core/.../crypto`, `prover`, `flow`)

- `crypto/` is a Kotlin port of the reference `crypto-py/ipp_crypto`: Poseidon2, byte packing, the Merkle trees, the
  trust-anchor leaf, the document leaf, the private and scoped nullifiers, the chain commitments and the public input
  layouts. `CryptoVectorsTest` compares every function with the results of `nargo execute`
  (`crypto-py/tests/vectors/noir.json`), so the three implementations (Noir, Python, Kotlin) agree.
- `prover/Prover.kt`: a thin interface over the native library built in `prover-native/`: `version()`, `prove(circuit,
  inputs)` and `verificationKey(circuit)`. The native `prove` returns `u32be(proof length) || proof || public inputs`;
  `Prover.decode` reads that. **The prover must report Barretenberg 5.2.1** (`Toolchain.BB_VERSION`, from
  `circuits/TOOLCHAIN`): `Prover.requireExpectedVersion` refuses to start otherwise, because the canister's verifier
  rejects proofs of other versions. The version string only has to contain `5.2.1` as a whole number.
- `flow/ProofFlow.kt` answers one request with a document just read: `DocumentOpening` (salt, DG1, private nullifier from
  the SOD, DG15; `SodParts` takes the SOD's content and signature in the form the circuits take them) and its leaf; the
  registry's leaves are downloaded and the app computes its own path; if the leaf is not in the tree the three
  registration proofs are made and sent first; then the request proof. **Every proof is checked against the request
  before anything is sent**: its public inputs must carry the request's scope id, binding, mask, min age and the tree
  root the app computed, and the fresh-chip-authentication value if the request demands it; a registration proof must
  output the leaf the app computed. A request that demands the chip's proof is refused up front for a document that
  cannot give it.
- The flow stores nothing. It is handed the document's opening: a fresh one, or that of a document the user chose to
  remember, which skips registration while its leaf is still in the tree (see "What the phone keeps").
- Progress (`progress/`): the flow says which proofs it will make (`FlowEvent.Plan`: the three registration proofs if
  the document is new to the registry, then the request proof) and reports each step. The screen lists the steps by
  name with the time each took and, for the proofs, how long they may take. The first guess comes from the circuit's
  size in gates (`CircuitGates`, from circuits/BENCHMARKS.md) and a speed assumed for a mid-range phone; every proof the
  phone makes corrects that speed (`ProvingSpeed`), within the same run and for the next one. The app keeps that one
  number between runs, not which circuits it proved, which would say what kind of document was read. The line that
  names the running step is a live region, so TalkBack says each new step; the ticking clock is not read out.
- A document no circuit covers gets its own screen instead of an error: what it means (nothing is wrong with the
  document, nothing was sent), what the user can do, the app's finding, and "Copy technical details". What is copied is
  shown in full on the screen: `TechnicalDetails` names the algorithms the document uses with their object identifiers,
  the sizes of its keys, and the app's version, **and nothing else**. It never reads DG1 and quotes no names, dates,
  serial numbers, key values or signatures; an RSA exponent is named only if it is 3 or 65537, because any other one
  would point at the key. `TechnicalDetailsTest` checks that for every synthetic document: besides the words of the
  machine readable zone it fails on any row of nine or more digits or hex digits outside an object identifier, and on
  the document's own keys, signatures and certificate serial number in decimal or hex. One of its tests plants each of
  these in the text and expects the check to object, so that the check cannot go blind unnoticed.
- After a proof the app says "Done. You can go back to <the requester's label> now", what the requester can now see,
  and what level of chip proof the passport gave (`aa_fresh`, `aa_skipped`, `none_unsupported`) in plain words.
- **The return link.** A request may name one (`return_url` of `request_info`, protocol section 8, "The return link"). It
  is the requester's claim: it is not in the binding and nothing vouches for it. `ReturnLink.of` checks it again with the
  registry's rules (`https://` in lower case, at most 512 bytes of printable ASCII, a DNS host name that is not an IP
  address, no user name, no backslash, no fragment), and a link that fails any of them is treated as no link.
  `ReturnLinkTest` reads the registry's own examples out of `canisters/registry/src/return_url.rs`, so the two sets of
  rules cannot drift apart unnoticed. The done screen is reached only with the registry's `Verified` answer; with a
  link it has a button "Go back to <label>" that shows, under the label, the link's host exactly as it is stored (ASCII;
  punycode is not decoded), and a line that says the requester chose the address and the app cannot check who is behind
  it. Nothing is opened until the user taps. The tap hands the link to the phone with `ACTION_VIEW` (category
  `BROWSABLE`) and nothing else: no extras, no flags, no named app (`returnIntent`). The link is not kept: the history
  does not note it.
- A proof the registry refuses because this passport already answered this requester and scope (its text ends "...
  (nullifier used)", `RegistryRefusedException.alreadyAnswered`) is said in plain words, in the six languages: "This
  passport has already answered this service for this purpose. Each passport counts once." The registry's own text
  stays as the technical detail; every other refusal still says "The registry refused."
- The prover's native library goes to `prover-native/out/jniLibs/arm64-v8a/libippprover.so` (`sourceSets.main.jniLibs` in
  `android/build.gradle.kts`; AGP does not strip it again). It is in `tools/native-allowlist.txt`, so `check-apk.sh`
  accepts it and rejects any other `.so`. The circuits are not in the APK: they are downloaded (see "Circuit files").

**The registry's interface** is `canisters/registry/registry.did`. `RegistryDidTest` reads that file and checks the app against it: it
builds Candid messages from the file's own types (a small `.did` parser and encoder in the tests, independent of the
app's), feeds them to `RegistryClient`, and compares what the client sends with what the `.did` says for each method it
calls (`request_info`, `document_tree`, `leaves`, `csca_entries`, `register_document`, `submit_proof`, and
`http_request` for a chunk of a file, whose answer it builds from the file's `HttpResponse`). Every status
case and every `ChipAuth` case of the `.did` must be known to the app, and every field the app reads must exist. A
rename in the canister fails CI here instead of failing on a phone. `request_info` is called as a replicated call;
the others that change anything are update calls; the tree, the leaves and the trust anchors are queries. `result()`
is not used: only the requester can read it, and the app shows the outcome from the reply of `submit_proof`, which is
a certified reply. If that reply is lost on the way back, the app says the proof may have been recorded and asks
the user to check with the requester before trying again, because a request is answered once.

**Test registries.** A registry installed in test mode answers `environment = "test"`. The app treats anything other than
`"production"` as a test: the consent screen and the result screen start with a strip in the screen's colours turned
around (white on black in the light theme), "Test registry: not a real verification", the result is titled "Accepted by a
test registry", and a history entry is marked "Test registry".

**Witness builder.** `NoirWitnessBuilder` builds the inputs of all 48 circuits of `circuits/bin` as the JSON the native prover
reads (Noir's ABI input format: an object of the circuit's `main` parameters; integers and fields as decimal strings, byte
arrays as arrays of numbers, arrays of fields as arrays of strings, `country` as a string; compact, in the parameter order of
the reference). It is a port of `tools/synthetic-passport/synthetic_passport/circuit_inputs.py`. Which circuits a document
needs is decided by `CircuitSelection`, from what the document says about itself (see "Supported algorithms"). The
inputs that depend on the algorithm are the RSA-PSS salt length (`pss_salt_len`, read from the signature's parameters), ECDSA
signatures as r || s with the lower s (certificate, SOD and chip answer alike), curves that a certificate names or spells out,
the RSA exponent of a CSCA (found by trying 65537 and 3 on the signature; the circuit is `_e3` for 3), and, for an ECDSA chip
key, `aa_hash_size`: the hash, SHA-1 or SHA-256, under which the chip's answer verifies on the phone. DG14 names the hash too, but
only the one the chip used verifies, so DG14 is read only to say why neither does.

Two tests hold the builder to the reference. `WitnessFixturesTest` rebuilds the inputs of the two profiles with committed proofs
(`rsa_aa`, `ecdsa_noaa`) from the chip files (`tools/synthetic-passport/documents`), the trust anchors of the scenario and the
fixtures' manifests, and compares them with the reference's own `Prover.toml` files in `circuits/fixtures`, converted to the same
JSON (the reference writes TOML, not JSON, so the format of the text itself is the app's). `WitnessVectorsTest` does the same
for **every one of the 30 synthetic profiles**, against `app/core/src/test/vectors/witness`: the `Prover.toml` of each circuit
run, written by `app/tools/make-witness-vectors` from the reference (a registry that trusts the profile's CSCA alone, fixed
salts, two requests). CI runs that script again and fails if the committed files differ. In both, every parameter has the same
value in the same order, for all three registration proofs and every request proof; for an ECDSA chip key, the answer's other
valid form (r, n - s) must give the same inputs. These tests also check the document leaf of the manifest, so the SOD is read the
way the circuits read it: `e_content` is the LDS Security Object inside the signed data, `signed_attributes` the DER `SET` the
signature covers (JMRTD calls the latter its "eContent"; an earlier version of this app used it as the former and computed a
wrong private nullifier). The CSCA that signed a document signer certificate is found by trying the registry's trust-anchor
keys on the certificate's signature (the registry lists keys, not certificates and not curves: a 64-byte point may be on P-256
or brainpoolP256r1, and the signature decides; RSA exponents 65537 and 3 are tried, PKCS#1 v1.5 and PSS alike). A document whose CSCA the registry does not list is refused with that reason.

**Supported algorithms.** What the app reads from a document, and the circuit it picks (`CircuitSelection`, tested for every
synthetic profile and against `circuits/bin`, so a new circuit fails the test until the app knows it):

| Step | The document says | Circuits |
|---|---|---|
| CSCA signed the DSC certificate (`reg_dsc_*`) | the certificate's signature algorithm and hash, and the CSCA's key size, curve and exponent as found in the registry | RSA-3072: PKCS#1 v1.5 or PSS with SHA-256 (exponent 65537), PSS with exponent 3. RSA-4096: PKCS#1 v1.5 with SHA-1 or SHA-256, PSS with SHA-256 (65537); with exponent 3, PKCS#1 v1.5 with SHA-1 and PSS with SHA-256. ECDSA: P-256 with SHA-256, P-384 with SHA-256 or SHA-384, P-521 with SHA-512, brainpoolP256r1 with SHA-256, brainpoolP384r1 with SHA-384, brainpoolP512r1 with SHA-512 |
| DSC signed the SOD (`reg_sod_*`) | the SignerInfo's signature algorithm and hash, and the DSC key | RSA-2048: PKCS#1 v1.5 with SHA-1 or SHA-256, PSS with SHA-256. RSA-3072 and RSA-4096: PKCS#1 v1.5 or PSS with SHA-256. Any exponent (read from the certificate). ECDSA: P-256 with SHA-256, P-384 with SHA-384, P-521 with SHA-512, brainpoolP256r1 with SHA-256, brainpoolP384r1 with SHA-384, brainpoolP512r1 with SHA-512 |
| Data groups (`reg_dg_*`) | the hash of the LDS Security Object (for the data groups), and the SignerInfo's digest algorithm (for the eContent, whose digest the signed attributes carry) | SHA-1, SHA-256, SHA-384 or SHA-512 for each: all 16 pairs, `reg_dg_<hash>` when the two are the same and `reg_dg_<data groups>_sa_<signed attributes>` when not |
| Request (`request_*`) | the DG15 key and, for ECDSA, the chip's answer | no DG15, or no chip proof asked: `request_noaa`. RSA key of 1024, 1536 or 2048 bits, exponent 65537 or 3: `request_aa_rsa`. ECDSA key on P-256 or brainpoolP256r1, an answer that verifies under SHA-1 or SHA-256: `request_aa_ecdsa_p256`, `request_aa_ecdsa_brainpoolp256r1` |

A curve may be named in the key or spelled out (most CSCAs and some document signers do): the app compares the field, the
equation, the base point, the order and the cofactor with its six curves. A key restricted to RSASSA-PSS is read as the RSA key
it is. Limits of the circuits: the DSC certificate (TBS) is at most 1200 bytes, the eContent 700, the signed attributes 256, DG15 640.

Anything else is refused before any work, with a message that names it: SHA-224, RSA-1024 or RSA-1536 certificate keys, a
brainpoolP224r1, brainpoolP320r1 or P-224 key (or any other curve), a certificate over 1200 bytes, a chip whose answer verifies
with neither SHA-1 nor SHA-256, a PSS signature with a different MGF1 hash or a
salt over 64 bytes, and any combination that no circuit covers (for example ECDSA P-384 with SHA-1). It never uses another circuit
in its place. The one exception is by design: a chip key that no circuit covers does not stop a request that does not ask for the
chip's signature; it is answered with `request_noaa` (`chip_auth` `aa_skipped`). A request that does ask for it is refused with
the chip's key named. Not checked on the phone: the trailer of an RSA Active Authentication answer (only SHA-1 and SHA-256 have a
circuit; another one fails inside the proof).

**Size of the proofs.** Four circuits have more than 2^19 gates: `reg_dsc` and `reg_sod` for `p521` and `brainpoolp512r1`
(circuits/BENCHMARKS.md). The 2^20-point SRS the app ships (see "The prover") is what lets the phone prove them; the others use
only as many points as they have gates.

**Two privacy rules** (from the circuit review), with tests in `PrivacyTest`. Every blinding value (`salt_1`, `salt_2`, the leaf
salt) is a uniform element of the field from a `SecureRandom`, by rejection sampling: a salt that anyone can guess (a constant,
or derived from the document) would let whoever has the document signer certificate or the chip data recompute the document's
commitments and find it in the registry. The tests fail on a constant or repeated salt (checked by temporarily making
`randomSalt` constant: four of them fail), on a salt shared between registrations, and on one equal to the document's own
data. And a request proof uses the registry's latest root, read just before proving and again after a registration; nothing
about a tree is kept between runs, so the root of the phone's own registration does not reappear in its requests.

**Circuit files: downloaded, not shipped** (`core/.../files`; the maintainer's decision of 29-30 Nov 2026). The 48 compiled
circuits (`<circuit id>.json`, 109 MiB, 76 MiB of the old APK) are no longer in the APK, debug or release. The APK holds
their **pins**: for each program its size, its sha256 and the sha256 of each of its chunks of 1 MiB (`CircuitPins`). The
build writes them into the code from `canisters/registry/files.manifest.json` (`core/build.gradle.kts`), the manifest the
registry canister is built with, so the app accepts exactly the files that canister takes in; `CircuitPinsTest` holds
them to `circuits/app-assets.manifest.json`, the sha256 of the circuits as `circuits/scripts/build-app-assets` compiles
them from source, and CI and the release build check that the manifest is what the compiled circuits give
(`canisters/scripts/files-manifest check`); the release build also looks for the sha256 of every circuit it compiled in
the APK's code. `tools/check-apk.sh` fails on an APK that has a circuit in it, under `assets/circuits/` or as an asset
of any other name.

- *From where.* From the registry of the request, which the app has checked against its own list (`RegistryPolicy`), and
  from nowhere a link or a reply names. `RegistryClient.fileChunk` sends the query the HTTP gateway would send, to the
  registry's own `http_request` (`GET /files/<file id>?chunk=<n>`), through the API endpoint the app uses for everything
  else. **It does not use the gateway's address of the canister** (`<canister id>.raw.icp0.io`), for three reasons. That
  host name carries the registry's canister id into DNS and the TLS server name, where every network the phone is on
  reads it; through the API the id stays inside TLS, and the app names no host it did not name before. A local replica's
  gateway refuses these files on `localhost` (they carry no certificate: 503) and serves them only for a host name a
  phone does not resolve, so a phone on `adb reverse` could not download. And the raw domain is one dependency less.
  `HostPolicy` now allows the three API hosts exactly and no host below them, so the app cannot reach a canister's own
  host names at all.
- *How.* `FileDownloader` fetches a file chunk by chunk. A chunk is taken only if the registry answered 200 with exactly
  the pinned number of bytes and they hash to the chunk's pin; then it is appended to `<file id>.part`. When all chunks
  are there the whole file must hash to its pin, and only then is it renamed into place (one rename). A download that
  broke goes on where it stopped: the chunks an earlier try left are hashed again before they are built on. A file is
  hashed once more every time it is read for a proof (`FileStore.read`); one that no longer matches is deleted and fetched
  again. The answers are not certified, and need not be: the pins are what makes a file the right one (a wrong answer,
  from the canister or from a node on the way, fails the hash). A query's answer holds one chunk of at most 1 MiB, well
  under the 2 MiB a message of the IC carries.
- *When, and what a download tells (T16).* In a request, after the app knows which circuits the document needs and
  before the first proof (`CircuitSource.prepare`, the step "Download the proof files" with the megabytes so far).
  Fetching exactly those circuits would tell a watcher which algorithms the document uses, which narrows its country.
  So (`Blur`): with any request circuit come all four (3.2 MiB; nothing then says which chip key the document has, and
  a remembered document's later requests fetch nothing); with each of the three registration circuits come two others of
  the same step (`Blur.OTHERS`); and the order of the files does not depend on which are needed. The others and the
  order are drawn with a random value the phone makes once (`Settings.downloadSeed`; it says nothing about a document),
  so the same document always brings the same thirteen files and a second try shows nothing new. **This blurs, it does
  not hide**: the needed circuits are among those fetched, and someone who knows which combinations real countries use
  can still narrow it. It has a price: a document needs 1.9 to 15.8 MiB itself (2.7 MiB for the most common kind, an RSA
  chain with SHA-256), and with the others it fetches 20 to 31 MiB, 25 on average, once. What hides it is "Download
  everything now" (About and licences, "Proof files": 109 MiB, once, and no document needs a download after it); the
  same screen says in plain words what a download tells, shows how many files are on the phone and deletes them.
  The registration that follows names its three circuits to the registry anyway (`circuit_id` in `register_document`),
  so the blur is against whoever watches the download, not against the registry.
- *When it does not work.* A registry that does not have the files (404, or one from before it served files), a wrong
  file and no network each end in the failure screen with a sentence of their own ("The registry does not offer the
  proof files right now...", "...was not the one this app expects...", "The network could not be reached..."), "Nothing
  was sent" and "Try again", which goes on with what has arrived. Nothing is proved, registered or sent before the
  circuits are there (`ProofFlowTest`).
- *Where they are kept.* In `noBackupFilesDir/circuits`: public files, the same for everyone, with no note of which
  document they were fetched for (with the others that came along, the folder does not say it either).
- *Against a real canister.* `LocalRegistryFilesTest` fetches all 48 circuits from the registry of a local IC through the
  app's own client and checks each against its pin. It runs when the build names a local IC
  (`tools/build.sh -Pipp.localIc=<canisters.json> :core:test --tests '*LocalRegistryFilesTest'`) and is skipped otherwise.

**The SRS stays in the APK.** Every proof needs it, whatever the document, and the prover loads the whole file once per
process, so fetching it on demand would save nobody a byte: it would only move 64 MiB from the installation to the first
proof (about a minute more at 10 Mbit/s, on top of a registration that takes about as long, while a request is waiting),
and make the first proof of every user depend on a download with no fallback. Without the circuits the release APK is
103.9 MiB (a clean debug build 105.7 MiB, where it was 182.2 MiB with them); without the SRS as well it would be 39.9 MiB, at
that price. What shipping it costs: every update of the app carries the same 64 MiB again. The table of what the APK is
made of is in docs/RELEASING.md.

**The prover.** `NativeProverAdapter` puts the prover teammate's `NativeProver` (`libippprover.so`, built from source in
`app/prover-native`) behind `Prover`: `prove` returns the proof and the public inputs decoded from the library's answer, and the
version check refuses anything but Barretenberg 5.2.1 (`"bb 5.2.1 / acvm 1.0.0"` passes). It proves with at most four threads.
The library's own error text can quote values from the circuit's inputs, so the adapter drops it: the user sees "the prover
refused the inputs of this circuit, or could not read its files" (R1). Without the library in the build (a debug build made
without it) every call says it is not part of the build. The Merkle path comes from the native library too
(`NativeProver.merklePath`; Barretenberg's Poseidon2 instead of `BigInteger`), with the Kotlin path as the fallback. The SRS is
`bn254_g1.dat` (2^20 points, 64 MiB) and `bn254_g2.dat` made by `prover-native/srs.sh`, shipped as `assets/srs/`: `tools/build.sh` runs
the script, which downloads the first 64 MiB of Aztec's file and fails unless both files have the recorded SHA-256; the app
copies them once to private storage and checks both hashes again before the first proof (`SrsFiles`, and a test that fails
if its pinned hashes differ from the script's). Where the library goes: `app/prover-native/out/jniLibs/arm64-v8a/libippprover.so`.
CI builds it in its own job, cached under a key made from `app/prover-native` (without the Markdown) and `circuits/TOOLCHAIN`,
so the first run after a change to either takes most of an hour and the others take seconds; the reproducibility of the
library itself is checked by `prover-native.yml`.

**What is stubbed.** Nothing in the proof path: the witness builder, the prover and the registry calls are real. What has
never run: the library on a phone (the prover teammate also had no device), the whole flow against a registry canister, and
the SRS copy and the adapter on Android (the JVM tests use fakes for them).

**Known cost.** The phone computes its Merkle path itself (protocol section 8), which hashes every leaf once. Poseidon2
in Kotlin takes about 0.6 ms per hash on a loaded laptop, so a tree of 10^4 leaves would cost about 13 s and 10^5 about two
minutes there; the native library is used instead (see above) and the Kotlin path is only the fallback.

## The photo (`core/.../photo`, `openjpeg/`, `android/.../photo`)

DG2 is a BER structure around an ISO/IEC 19794-5 (or the newer 39794-5) facial image record, and the picture in it is a
JPEG or JPEG 2000 file (a JP2 file, or a bare codestream). `FaceImage.of` (core, plain JVM) finds the first picture in the
biometric data block by its file signature and names its format; a DG2 with no picture, or another format, gives none.
`AndroidPhotoMaker` then makes the small picture: a JPEG is decoded by the framework (`BitmapFactory`, at the largest
power-of-two reduction that keeps the result at least as large as the kept size, after checking its header says JPEG and not
more than 2 million pixels); a JPEG 2000 picture is decoded by **OpenJPEG 2.5.4 (BSD-2-Clause), built from source with the
pinned NDK**, exactly as Tesseract is. A file reaches a decoder by one way only, `FacePhotos` (core): it hands the file to
the decoder only if it hashes to what the SOD lists for DG2, so the check does not depend on who called. The decoding runs
on the worker thread, not the main one, and an `OutOfMemoryError` ends in "no picture", not in a crash. As soon as the picture
is made, the chip that goes on to the proof is the one without DG2 (`ChipData.withoutPhoto`).

- `tools/fetch-openjpeg.sh` fetches OpenJPEG's repository at the commit of the tag v2.5.4 (`6c4a29b0...`, only the library's
  directories) and fails unless the commit is that one **and** the sha256 over every file of the checkout is the one in the
  script (`0956952667...`, the same kind of tree hash as `prover-native/sources.lock`). `tools/build.sh` runs it. It is not a
  release tarball: GitHub makes those archives on request and does not promise their bytes.
- The `:openjpeg` module builds `libippjp2.so` from one CMake file (`openjpeg/src/main/cpp/CMakeLists.txt`): the decoder's
  sources, listed there, with the two configuration headers written out and no threads, and `jpeg2000.c`, about 300 lines of
  JNI. HTJ2K, the high throughput code-blocks, is **left out**: `ht_dec.c` is not compiled and `ht_stub.c` (ours, one function)
  answers that such a code-block cannot be decoded; no passport's picture uses them. The same file builds for this machine in
  `openjpeg/test-host.sh` and `openjpeg/fuzz.sh`. The flags are those of `:tesseract`: release,
  16 KB pages, no build id, build paths and the date mapped away (the two-build job of CI covers it), and the library
  exports its one JNI function and nothing else.
- `jpeg2000.c` reads what the file promises **before OpenJPEG is given it**, and what is bounded is exactly this:
  - the input is at most 1 MiB; for a JP2 file, the codestream box (`jp2c`) must **reach the end of the input** (OpenJPEG reads
    the codestream to the end of the input, so a box that ended early would hide what follows it from every check below), and a
    **palette** (`pclr`, `cmap` in the header box) is refused;
  - the SIZ marker segment (at the start of a bare codestream, or in the `jp2c` box) must say 1 to 4 components of at most 16
    bits, a picture of at most 4096 pixels a side and 2 million pixels, a sane tile grid, and at most 1024 tiles (OpenJPEG
    allocates for the tiles and the components while it reads the header; the other components cannot be larger than the
    picture's grid, so that bounds them all);
  - every marker segment after SIZ is on an **allow-list** (`markers_acceptable`: SOT, SOD, EOC, COD, COC, QCD, QCC, RGN, COM,
    TLM, PLM, PLT, PPM, PPT, CRG; POC, CAP, CPF, CBD, MCT, MCC, MCO and every marker it does not know are refused, because
    OpenJPEG skips an unknown marker by looking for the next one it knows, not by the length the file gives, so a segment the
    walk skipped could hold a COD that OpenJPEG then reads; an EOC before the first tile-part and an SOD outside one are
    refused for the same reason: OpenJPEG has no handler for them in the main header and skips them like unknown markers).
    The main header's COD and COC may ask for at most 16 quality
    layers, 10 wavelet levels and precincts of at least 16 samples, no HT code-blocks, and the tile-part headers may carry no COD
    or COC at all. That came from the fuzzer: a kilobyte asking for 63491 layers and 28 levels kept the decoder busy for more
    than twenty seconds (kept as a regression, `fuzz/regressions`);
  - OpenJPEG is told to **ignore a palette, a component mapping and channel definitions**
    (`OPJ_DPARAMETERS_IGNORE_PCLR_CMAP_CDEF_FLAG`): it applies a palette while it decodes, after all of the above, and one
    component becomes up to 255 (a 2 KB file made it allocate 1.9 GB: `fuzz/regressions/palette-255-channels.jp2`);
  - after the header, the size of **every** component, and the sum, is checked again.

  **Not bounded: the time a decode takes** (what a file may ask for is bounded, not timed). It decodes only from the array it
  is handed, sets no message handler, and returns null for anything it does not accept; the picture is decoded at the smallest
  scale that still has the kept size (a JPEG 2000 codestream can leave its finest levels out), which also keeps the memory
  small; a codestream with no level to leave out is decoded whole (OpenJPEG keeps a reduction it has refused, and the decoder
  then reads outside its table: a crash found in review, tested now). Grey and colour pictures of 1 to 16 bits, signed or not,
  with sRGB or sYCC (and chroma at a lower resolution) are handled; CMYK and e-YCC are refused.
- `tools/native-allowlist.txt` lists `libippjp2.so`. `tools/check-apk.sh` fails unless the APK has it, unless it exports
  exactly `Java_org_smartsocialcontracts_passportproof_jp2_Jpeg2000_decode`, unless the app's code names that class, and unless
  it imports **exactly** the functions of `tools/libippjp2-imports.txt` from the system (memory, strings, numbers and the
  loader's own: 20 names; nothing that opens a file or a socket, logs or runs a program). It is an allow-list because a list
  of forbidden names does not see what the NDK makes of `open()` (`__open_2`), `write()` (`__write_chk`) and the rest. It is a
  tripwire and not a proof: code can make a system call without importing anything. What it stops is the decoder growing a
  use of the C library's files, sockets, logging or processes while nobody reads the list. `build/sbom.py` lists OpenJPEG
  (commit and tree hash), `NOTICE` and the in-app licences name it.

The JNI function's loading and behaviour are checked without a phone by `openjpeg/test-host.sh <work-dir>`, which CI runs:
it builds the library for the CI machine from the same files and calls it from a JVM (`openjpeg/tests/JniSmoke.java`) on the
made-up faces of `tools/synthetic-passport/faces`: a lossless JP2 comes back pixel for pixel, the sizes it chooses are those
`Thumbnail.sampleSize` gives, a lossy codestream and a grey picture and a picture marked sYCC are right, and what is not a
picture, what promises too much (65535 tiles of four components, 64 components, a first component subsampled beside
full-size colour, a header that says 100000 pixels: refused from the SIZ marker, and the memory of the process does not grow
by what they ask for), a codestream that says its blocks are HTJ2K, a JP2 box that lies about its length, a picture with one
resolution level, and 600 damaged variants (cut short, bits flipped; a fixed, seeded set) end in null or in a picture of the
size it says, never in a crash. That damaged set is a regression test and **not a fuzzing campaign**: it missed the
one-level crash found in review. `openjpeg/fuzz.sh <work-dir> [seconds]` is the real thing: a libFuzzer build of the
same sources and `decode()` with AddressSanitizer and UBSan, started from 30 small seeds (`fuzz/seeds`, made by
`fuzz/make_seeds.py`: the made-up face at 48 x 64 pixels with tiles, layers, every progression order, precincts, the
two transforms, grey, one level; the last two bytes of an input choose the wanted size) and the markers of
`fuzz/jpeg2000.dict`; run through `tools/sandbox.sh`, not in CI. With the one-level fix taken out it finds the review's
crash (`tcd.c:1605` in `opj_tcd_decode_tile`) within minutes. What it found on the fixed code, and what came of it: a
kilobyte that asks for 63491 layers and 28 levels and keeps the decoder busy for more than twenty seconds (fixed, see above,
kept as a regression), and a zero offset added to a null pointer in the inverse wavelet of an empty band, twice (`dwt.c`;
undefined in C, no instruction in any compiler, no memory error: UBSan's `pointer-overflow` check is left out of the fuzz
build, with the reason in the script). The last run, of the final code: **2,284,345 inputs in 40 minutes, no finding**
(AddressSanitizer and UBSan, 30 seeds; one machine, one run: not a proof). **Not run on a phone**: the library on arm64,
BitmapFactory's decoding of a real passport JPEG, and every real chip's DG2.

Tested on the JVM (`PhotoTest`, `DocumentPhotoTest`, `NfcChipReaderTest`): finding the picture in the DG2 of the four
synthetic photo documents (`tools/synthetic-passport/documents-photo`: JPEG, JP2, J2K, grey; the pictures are a drawn
cartoon, never a person) and not in the placeholder DG2 of the others, in a DG2 of another format, or in damaged files;
the size rule; the DG2 hash check (a flipped bit is `PHOTO_MISMATCH`, and `FacePhotos` starts no decoder for a file that does not
match, is another document's, was not asked for or was refused by the chip); the record's round trip, the switch off deleting
the picture, deleting one and all, and a record of version 1; the chip being asked for DG2 only when told to, on every retry;
the chip that goes on to the proof having no photo; and that none of the picture is in the technical details or in the inputs
of the proofs.

## Test documents

The tests that need a chip use the documents of `tools/synthetic-passport` (`rsa_aa` and `ecdsa_noaa`), made by an
independent implementation, through `ToolPassport` and `ReplayChipReader`. Active Authentication answers for the RSA
profile are computed with the tool's key by ICAO's formula, in both forms ISO 9796-2 allows (F^d, and the smaller of F^d
and n - F^d); RSA AA with every trailer hash is also checked against BouncyCastle's ISO 9796-2 signer, and ECDSA AA
against BouncyCastle's plain ECDSA. The tests read the repository's files through the `repo.root` property, so they
fail if the tool's `passport.json` layout changes.

## Reading the MRZ with the camera

The MRZ screen has a button that opens the back camera (Camera2, a framework API) and reads the zone with Tesseract and
Leptonica, **built from source with the NDK** by the `:tesseract` module from the sources of Tesseract4Android at a pinned
commit (`tools/fetch-tesseract.sh`; no JitPack, no prebuilt library), with the MRZ language data of Doubango's
tesseractMRZ pinned by commit and SHA-256. The frame is cut to the band of the zone and turned upright (`FrameCrop`), read,
searched for lines of the right lengths, corrected where letters stand for digits, and accepted only if the check digits of
the document number and both dates hold and the same key comes out twice in a row (`MrzText`, `MrzScanner`). The result
fills the manual fields for the user to confirm; typing works exactly as before and keeps working if the camera is denied or
fails. Provenance, versions, licences, build flags and what is not known: [docs/design/mrz-ocr.md](../docs/design/mrz-ocr.md).
The four libraries are in `tools/native-allowlist.txt`. **Not run on a phone**: the OCR itself, the camera and the guide
frame are untested; the text logic and the frame crop are unit tested.

Building needs the NDK and CMake: `tools/fetch-toolchain.sh` now fetches NDK r27b and CMake 3.22.1 by SHA-256 as well, and
`tools/build.sh` runs `tools/fetch-tesseract.sh` first.

## Scanning a request

A phone's own camera app does not open `ipp://` links on every phone, so the home screen has "Scan a request": it opens
the back camera on the same screen and through the same class as the zone reader (`camera/BackCamera`, the same CAMERA
permission), reads the QR code and hands its text to `RequestRef.parse`, exactly like a pasted link. A code that is not
a request link is not followed: the screen says so and keeps looking. Pasting and opening a link work as before, also
when the camera is denied.

**The camera (R7)** is used for these two things only, the machine readable zone and the QR code of a request, and
only while one of the two camera screens is shown. Frames live in memory and are never stored or sent.

The decoder is ZXing's core (`com.google.zxing:core` 3.5.4, Apache-2.0), used through `core/.../qr/QrCode`. It is
allowed under R3 and R12 because it is none of what they exclude: it is plain Java from Maven Central, pinned by
SHA-256 in `verification-metadata.xml`, with no native code, no network code and no tie to Play Services, ML Kit or
any Google service (the `com.google` in its name is where the project began; the policy tests' list of forbidden
groups does not include it, and `check-apk.sh` still finds no Google service class). Its licence and notice are in
"About and licences". Tested on the JVM: a link drawn as a QR code into a camera frame is read at all four rotations,
noise gives nothing, and other text is not taken for a request. **Not run on a phone.** Both camera screens are
landscape: the preview is turned and scaled for that orientation (`BackCamera.orient`), and the scanner reuses it
unchanged rather than add an upright preview nobody could try.

## What the phone keeps

Nothing, unless the user asks (R1). What it can keep, all of it only on this phone, in files the system does not back
up, sealed with AES-256-GCM keys that live in the Android Keystore (`store/KeystoreKey`):

- **My documents** (the maintainer's decision of 29 Nov 2026; `core/.../documents`, `store/DocumentFiles`). On the
  screen before the proof the user can switch on "Remember this document". A remembered document skips registration
  the next time it is read, and it is listed under "My documents" with a nickname the user chose, the issuing country,
  the expiry date and the last three characters of the document number. The holder's name is kept only while the user
  has "Show name" on for that document; turning it off deletes the stored name (for a document with "Answer without the
  chip" on, below, the name also stands in the kept DG1, and goes from there only when that switch is turned off). What is stored per document is the
  leaf salt and the private nullifier (what links the phone to the registration), a SHA-256 over that salt, DG1 and DG15
  by which the chip is recognised, and those few facts; **not DG1**, so the name, the full number and the date of
  birth are not on the phone unless the name was asked for (or the user turned on "Answer without the chip" for that
  document, below: the one case in which DG1 is kept). Because DG1 is not kept, a name switched on later appears
  the next time the document is read. There is one file per document; "Delete" removes one, "Delete all" removes the
  files and the key. "Delete all" is offered whenever anything is kept, also when nothing can be shown: a record whose
  key is dead can still be deleted.
- **How to open the chip** (the maintainer's decision of 29 Nov 2026, after he chose a remembered passport in a request
  and was asked for its details again). Each document also keeps its `ChipAccessKey`, the derived key described under
  "Reading the chip", in the same sealed record: SHA-1 over the number and the dates (20 bytes), and the CAN of an ID
  card if one was typed. It is not the number, the dates or DG1, and they cannot be worked out from it (a document
  with "Answer without the chip" on keeps them all the same, in DG1, until that switch is off: turning the key's switch
  off deletes the key, not them), but it opens
  that chip for whoever holds it, so it is sealed like the rest and shown nowhere: not in the list, not in "Copy
  technical details" (`TechnicalDetailsTest` forbids its hex), not in the history, not sent. Each document has a
  switch **"Remember how to open the chip"**, on by default (also in the forms "Remember this document" and "Add a
  passport"), with one line saying what it keeps; **turning it off deletes the key at once** (`Documents.keepChipKey`),
  deleting the document deletes it with the record. Turning it on again keeps nothing yet: the key comes from the next
  chip read with typed details. Version 2 of the record (`RememberedDocument`) added the key; a version 1 record, from
  before it, reads as "switch on, no key", and the first chip read with typed details fills it in (`Documents.seen`,
  which writes only if something changed: a read with the stored key writes nothing and needs no screen lock). The
  screen says so where the details are asked for: for a document that was chosen ("These details will be saved as a code
  for this passport..."), and, when documents are remembered and none was chosen, because the document is known only
  after the chip is read ("If this passport is one of your remembered documents, a code made from these details is
  saved for it..."); and in the list ("Nothing is kept yet..."). The forms' notes on what is kept ("Remember this
  document", "Add a passport") name the code too.
- **The photo** (the maintainer's decision of 29 Nov 2026, the "middle path"; R9). **Off unless the user turns it on,
  per document**: each remembered document has a "Show photo" switch next to "Show name". Only then is DG2 read from the
  chip, and only a small picture made from it is kept, in the same sealed record as the name (version 3 of the record:
  the switch, at its end, and the picture, a JPEG, in the field that was always empty before; a record of version 1 or 2
  opens with the switch off and is written as version 3 when it is next saved).
  - *When it is read.* When a passport is added, if the user turned on "Also read the photo" on the details screen (off by
    default); and at the next read of a document whose switch is on and which has no photo yet: when the user chose it
    from My documents for a request (the details screen says "Its photo will be read too"), or with the button "Read the
    photo now" on its card, which reads the chip for that document alone and keeps nothing else. A document read in a
    request without being chosen is **not** asked for its photo: the app does not know which document it is before
    reading, and My documents is locked. The question to the chip is decided by the chosen document, not by the one that is
    held to the phone: if the user chose document A (photo pending) but holds another passport, that chip is asked for DG2
    too. The file is checked against its SOD, but it is **decoded and kept only if the chip is a remembered document that
    has its own switch on and no photo yet**; otherwise it is dropped unused. The card says when the photo is still to be
    read. If the chip will not give the photo, the document is added or the proof goes on without it and the screen says so.
  - *What is kept.* Not DG2 and not the picture the chip holds, but a new JPEG of at most 144 x 192 pixels (quality 80,
    about 3 KB): the list shows it 54 dp wide and the document's own screen (tap the photo) twice that, which is what
    this size fills sharply; anything larger would keep more of a face than the app can show. It is made by decoding,
    scaling and encoding again, so nothing of the original, its metadata included, is in it.
  - *Turning it off* deletes the stored picture at once (the record is written again without it); "Delete" and "Delete
    all" remove it with the record. It is shown in My documents (the list and the document's own screen) and nowhere
    else (the screen that asks which document a request is about shows the figure). It is never sent, never part of a proof or a request, and not in "Copy technical details", which never reads
    DG2; the app writes no log, no cache and no clipboard text of it, the files are not backed up, and the window is
    `FLAG_SECURE`. `DocumentPhotoTest`, `PhotoTest` and the policy tests check the parts of this that a test can see.
- **Answering without the chip** (the maintainer's decision of 29-30 Nov 2026). **Off unless the user turns it on, per
  document**: each remembered document has a switch "Answer without the chip" (also, off, in the forms "Remember this
  document" and "Add a passport"), with the sentence "Answer requests that don't need the chip without holding the
  passport to the phone", what it keeps, and that anyone who can unlock the phone can then answer such requests with it.
  - *What is kept.* What the request proof is made from, and nothing more: **DG1** (the machine readable zone as the
    chip holds it: name, number, nationality, date of birth, expiry; 93 bytes for a passport) and **DG15** (the chip's
    public key) if the document has one, which the proof takes as its hash. With the salt and the private nullifier the
    record already has, that is the opening of the document's leaf (`RememberedDocument.keptOpening`). It is in the same
    sealed record as everything else (version 4 of the record: the switch and the two files at its end; an older record
    opens with the switch off), behind the screen lock, shown nowhere, never sent, not in "Copy technical details", and
    it enters a proof only as a private input, as when it is read from the chip. **Not kept: the SOD**, so nothing that
    could register the document is on the phone, and not the chip's answer to a challenge, which cannot be kept.
  - *Turning it off* deletes the two files at once (`Documents.answerWithoutChip`: the record is written again without
    them); "Delete" and "Delete all" remove them with the record. Turned on for a document that is remembered already,
    it keeps nothing yet: DG1 is not on the phone, so the files are kept from the next read of that chip
    (`Documents.seen`), and the card says so.
  - *When it is used.* In a request the user chooses the document from My documents (the screen lock was confirmed for
    that). If the request **does not require fresh chip authentication** (mask bit 8 is not set) and the document has its
    files, the app does not go to the chip: a screen titled "The chip will not be read" names the document and the
    requester's label, says what the proof will therefore say about the chip, and offers "Answer without the chip" or
    "Read the chip instead". Nothing is proved before the user taps. For a request that does require the chip the
    document is read as always; the core refuses to answer such a request from stored data whatever the screens do
    (`ProofFlow.runWithoutChip`, `FlowFailure.CHIP_NEEDED`), before it asks the registry anything.
  - *What the result says.* The proof is `request_noaa`, the same proof as from a chip that was read but not asked to
    sign, built from the same inputs (`WitnessVectorsTest` compares them for every synthetic profile, and with the
    reference where the reference made that proof). The registry therefore records `aa_skipped` for a document with a
    chip key and `none_unsupported` for one without, exactly as the protocol defines them (section 4), and the done
    screen says which, in the same words as always. A requester cannot tell such an answer from one made with the chip
    but without its signature: one that needs the chip itself asks for it.
  - *Only a registered document.* A registration is made from the SOD, which is not kept. A document whose leaf is not
    in the registry's tree (it was added without a request, or this registry is another one) cannot answer without its
    chip: the app says so ("...registering needs the chip. Hold the passport to the phone this once.") and offers to
    read it (`FlowFailure.REGISTERING_NEEDS_CHIP`).
  - *What it costs.* Whoever can unlock the phone and open My documents can answer requests that do not need the chip
    as that document, without holding the passport. That is the user's choice per document, and the switch says it.
- **Add a passport** (the maintainer's decision of 29 Nov 2026) puts a passport in the list without a request: from My
  documents, and from the home screen while the list is empty. It is the same path as in a request (the details typed
  or read by the camera, the chip read with the same guidance, the same checks of what was read), then a nickname and
  the "Show name" switch; the photo is asked for on the details screen, before the read. There is no request, so the chip is not asked to sign anything, and **nothing is sent and
  nothing is registered**: the registry takes a registration only for an open request (`register_document(request_id,
  proofs)`). The phone keeps the same record as above, with a salt it drew and the private nullifier worked out from
  the document, and the first request answered with that passport registers it; later ones skip registration. The
  screen says so: "It will be registered the first time you answer a request with it. Nothing is sent now." A passport
  that is in the list already is not added twice.
- The key of My documents works only for 30 seconds after the user confirmed the phone's screen lock or fingerprint
  (`setUserAuthenticationRequired`). The app asks with the system's own confirm screen
  (`KeyguardManager.createConfirmDeviceCredentialIntent`, `store/DeviceAuth`) whenever the list is opened, and again if
  a change comes after the 30 seconds. That screen needs no permission; the newer `BiometricPrompt` would need
  `USE_BIOMETRIC`, and the app's permissions are NFC, INTERNET and CAMERA only (R7). The key is made in the phone's
  StrongBox where there is one, and from Android 15 it also refuses while the phone is locked
  (`setUnlockedDeviceRequired`; not on older versions, where such a key stayed unusable after an unlock by face or by
  a trusted device). On a phone without a screen lock nothing can be remembered, and removing the screen lock kills
  the key: what it sealed can then only be deleted, and the list says so.
- In a request the user can say which remembered document they are about to read ("Choose from My documents"). A
  document with a stored key goes **straight to the chip screen**, with a line saying the saved details are used: no
  camera, no typing (the list was opened with the screen lock a moment before; reading the chip with the stored key
  writes nothing, so there is no second prompt). If the chip refuses that key (another passport in hand, a renewed one)
  the app goes to the details screen with a plain message, and the typed details replace the stored key if the chip
  that opens is the remembered one. A document without a key (the switch is off, or it was remembered before keys
  existed) asks for its details as before, with its expiry date filled in, and says so if another document is then
  read. The chip is always read, and the document number and the date of birth are never stored, unless the user
  turned on "Answer without the chip" for the chosen document (above). The document that was
  read is matched to the list by its chip, whichever was chosen. A document remembered for a
  request that then fails to register is forgotten again.
- A document remembered by version 0.1.0-rc.1 (one opening, with DG1 in it, under a key that asked for nothing) moves
  into the list the first time My documents is unlocked; the old file and its key are deleted
  (`Documents.moveFirstVersion`, `FirstVersionOpening`). On a phone without a screen lock it cannot move, and a file
  with DG1 under such a key is not left lying: the app deletes it when it next shows the home screen and says so.
- **History** (`core/.../history`, `store/HistoryStore`): if the user turns it on, each proof that left the phone is
  noted: the requester's principal, the registry canister, the requester's label, what was asked (the mask and the
  minimum age, never what the passport answered), the time, and what became of it (accepted, refused by the registry,
  or sent with the answer lost). "Delete" removes one entry, "Delete all" removes the file and its key. **The history
  is off until the user turns it on** (`Settings.HISTORY_ON_AT_FIRST`), because R1 says to store nothing unless the user
  opts in; the brief for this feature said "default on", so this is a decision for the maintainer, and one constant.
  Turning it off stops the noting and leaves what is there until the user deletes it.
- The phone's proving speed: one number in the app's preferences (see "Proving").
- **The circuit files** the app downloaded (see "Circuit files"): public files, the same on every phone, in a folder the
  system does not back up, and with them one random value in the app's preferences that decides which other files come
  along with the ones a document needs. Neither says which document was read. "Proof files" (About and licences) shows
  how many are there and deletes them.

**Not run on a phone**: BAC and PACE on a real chip (BAC is run against a scripted chip that checks the keys and the MAC;
PACE from kept bytes is tested only by the spec being equal to the one JMRTD builds from the fields), the Keystore keys (the 30 seconds, StrongBox, the locked phone), the confirm screen and the
two sealed files of `FirstVersionOpening` are as the platform documents them and are untested. Unit tested with the
storage replaced (`DocumentsTest`, `HistoryTest`, `ProofFlowTest`): the records, the list's rules, answering without the
chip (the files come back from the record, turning the switch off deletes them, a request that needs the chip is
refused before the registry is asked, an unregistered document is sent to its chip), and what happens to the first
version's document (moved when the list is unlocked, kept if the list cannot be written, deleted when it cannot be
opened or the phone has no screen lock). A passport added without a request is tested through the same parts
(`ProofFlowTest`): the record is kept and the registry is neither asked nor told anything, the first request answered
with it registers it for that request, and the next one sends only the request's proof. Adding uses
`DocumentOpening.from` and `Documents.remember` only, and neither has a way to the network. `MainActivity` only calls
these at the right moments; those calls are not tested. Adding a passport checks what the chip gave (`ChipChecks`) but
not whether a circuit covers the document: that needs the registry's list of country keys, so it is known at the
first request.

## The screens (`android/.../ui`)

`MainActivity` decides which screen comes next and does the work between them. What a screen looks like is a function
in `ui/` that takes what to show and what its buttons do, and returns a View: `HomeScreens`, `PassportScreens`,
`ProofScreens`, `KeptScreens`. They are built from the parts of `Ui`, the design system:

- **Colour**: whites, blacks and greys only (`res/values/colors.xml` and its dark twin in `values-night`; the app
  follows the system setting). No accent hue. A problem is said with a frame, a sign and words in a heavier weight,
  not with red; what must not be missed (a test registry) is shown with the screen's colours turned around.
- **Type and space**: one scale (28, 17, 16, 14, 13 sp), a 24 dp gutter, parts 12 dp apart and sections 32 dp, one
  corner radius. Text sizes are in sp and nothing has a fixed height, so the user's font size applies.
- **Parts**: a main button (ink), a second button (outline), a quiet button (text), cards, labelled fields, switches,
  lines that lead on, and the scaffold of a screen: the way back at the top, a scrolling column, the actions fixed at
  the bottom.

Plain framework Views, drawables and one theme on `android:Theme.Material` (part of Android, not the Material
Components library): no AndroidX, no Material Components, no XML layouts (R3, R12). Every text field turns off the
keyboard's suggestions, asks the keyboard not to learn from what is typed (`IME_FLAG_NO_PERSONALIZED_LEARNING`, which a
keyboard may ignore) and is not offered to the autofill service.

**Words.** Every sentence the app shows is in `res/values/strings.xml`. The core reports what happened as codes
(`ChipFailure`, `ChipProblem`, `MrzProblem`, `FlowFailure`, `Blocked`), and `ui/Words` says it in the user's language.
What a lower layer says in its own words (the registry's refusal, the network's reject message, an internal check, the
finding about an unsupported document) is shown under a translated sentence as a "technical detail", in English.
Translations: German, French, Spanish, Italian, Dutch and Portuguese (`values-de`, `-fr`, `-es`, `-it`, `-nl`, `-pt`).
**They were made by a machine and await review by native speakers**; until then English is the reference.
`WordsInResourcesTest` fails on a sentence written into the app's code, on a translation that misses a string or has
one too many, and on a changed placeholder.

**Accessibility.** `ScreensTest` draws every screen in every state of `ScreenCatalogue` and checks each
(`Accessibility`): every control has a name for a screen reader (its text, its label, or a description), every
picture a screen reader would meet has words, everything that can be tapped is at least 48 dp in both directions, and
no text is cut off, also with the font twice as large and in German, the longest of the translations. `PaletteTest`
holds the palette to a contrast of 4.5:1 for text and 3:1 for the edges of controls, in both themes, and to greys.
Titles are headings, a screen's name is announced when it appears, a field's label is tied to the field, and the lines
that change while the user waits (the chip's progress, the proving step, a typing mistake) are live regions. The order
a screen reader walks is the order on the screen, top to bottom. Not checked by a test: the order itself, and what
TalkBack really says on a phone.

**Pictures of the screens.** The app's window is `FLAG_SECURE` (R1), so a phone cannot photograph it, in any build.
`ScreensTest` draws the same Views on the JVM with [Paparazzi](https://github.com/cashapp/paparazzi) 1.3.5 (Apache-2.0),
a test-only tool: it is a plugin and a `testImplementation` dependency of `:android`, pinned by SHA-256 like every
other dependency, and nothing of it is in the APK (the policy tests read the release classpath and the APK itself).
[docs/ui](../docs/ui) has every screen in light and dark. To draw them again after a change:

```
tools/sandbox.sh tools/build.sh :android:screenshots
```

The task runs the tests, files the pictures by name into `docs/ui` (and the five of the repository's README into
`docs/ui/readme`), and leaves the large-text and German sets in `android/build/ui` for looking at. The pictures are
documentation: CI draws and checks the screens but compares them with nothing.

## Policy tests (R2, R3, R7, R12, R13)

They run with the unit tests and in `tools/check-apk.sh`, and fail the build on:

- any URL in shipped code or configuration whose host is not the API host of an IC boundary node (`icp-api.io`,
  `icp0.io`, `ic0.app`, and `localhost` for tests). Keep other URLs out of source comments, put them in docs;
- any code that opens a connection outside the one transport class, which refuses other hosts itself (`HostPolicy`).
  The three hosts are allowed exactly: no host below them, so not a canister's own names either (`<canister
  id>.icp0.io`, `<canister id>.raw.icp0.io`), which would put a canister id into DNS and the TLS server name. The network
  security configuration lists the same three without their subdomains;
- a compiled circuit in the APK: anything under `assets/circuits/`, and any asset, whatever its name, whose sha256 is
  that of a circuit (`circuits/app-assets.manifest.json`). The app downloads them;
- any permission besides NFC, INTERNET and CAMERA, and any service, receiver or provider in the manifest;
- a dependency from Google services, Firebase, ML Kit, Play, analytics, crash reporting or install referrer, or any
  AndroidX library;
- JitPack, `mavenLocal`, dynamic versions, or a missing `verification-metadata.xml`;
- a native library that is not in `tools/native-allowlist.txt`, and, for the photo decoder, what `check-apk.sh` says above.

## Your own registry (a fork)

Another project can run its own registry, paid with its own cycles (canisters/README.md, "What a
deployer needs"), and its own build of this app. Three things in this directory are the fork's to change, and nothing
else names this project's canisters:

1. **The registry list**: put the id of your registry canister in `core/src/main/kotlin/.../core/KnownRegistries.kt`,
   the one file that holds it. A build with the list empty answers no request.
2. **The `applicationId`** in `android/build.gradle.kts` (`org.smartsocialcontracts.passportproof.dev` here), e.g.
   `org.example.passportproof`. Two apps with one id replace each other, and Android installs an update only if it is
   signed with the same key as the installed app, so choose the id once. The Kotlin package and `namespace` can stay.
3. **Your own signing key.** The build makes an unsigned APK on purpose; you sign it with your key (docs/RELEASING.md
   describes how this project does it, with a hardware key). Never reuse this project's key or its test key, and keep
   the certificate's SHA-256 fingerprint where users can read it. Your key signs your APK only: users who installed
   this project's app cannot update to yours.

Things a fork can trip over: the app opens `ipp://request?...` links, and the manifest names that scheme, so a phone
with both apps asks which one should open a link; a fork that wants its own links changes the scheme in
`android/src/main/AndroidManifest.xml` and `RequestRef` together. The release workflow and `build/rebuild.sh` build
the repository they run in (`IPP_REPO` names the one to rebuild).

## Reproducibility

CI (`.github/workflows/android.yml`) builds the unsigned release APK twice from the same commit on two runner images
(`ubuntu-24.04`, `ubuntu-22.04`), from different paths, with a different locale, time zone, umask and worker count,
and fails unless the SHA-256 of the two APKs is equal. Release signing is not done here (R14).
