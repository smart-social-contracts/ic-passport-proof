# Proving the chip is present (R5): Active Authentication and Chip Authentication

**Phase 0 research report** · 29 Nov 2026 · answers BRIEF.md §4.5, R4 and R5.
Labels used below: **[fact]** = stated in a primary source or read in code; **[claim]** = the source's own statement,
not checked; **[inference]** = my reasoning. Third-party code was read at the commits listed in §8.

## Summary

- **Only Active Authentication (AA) can prove chip presence to the canister.**
  - In AA the chip signs a challenge with a private key that never leaves it. Anyone can check that signature later,
    so it is a proof a third party can verify.
  - Chip Authentication (CA), PACE-CAM and Terminal Authentication give no such proof. Their transcripts are built
    from keys the phone itself knows, so a modified app could make them up. ICAO says this itself: CA transcripts
    "are non-transferable" (Doc 9303-11 §6.2).
  - So the proof result can honestly say only "AA verified" or "no chip proof". It should never say "CA".
- **AA can be checked inside the zero-knowledge proof, so the canister never sees the chip key.**
  - The canister picks a one-time random nonce (`raw_rand`).
  - The 8-byte AA challenge is the first 8 bytes of a hash over the nonce, canister id, scope, requester principal and
    expiry.
  - The circuit checks three things: the AA public key (DG15) is the one whose hash is in the state-signed SOD; the
    chip's signature is valid for that challenge; and the challenge was computed from the request's public inputs.
  - 64 bits is enough when the canister chooses the nonce, never reuses it, and keeps the expiry short (§4.4).
- **Cost is modest for RSA AA and moderate for ECDSA AA (estimate, to be measured).**
  - The estimates scale from the circuit sizes ZKPassport ships. An AA check is about 35–95k UltraHonk gates for RSA
    and 120–150k for ECDSA on 256-bit curves. Japan's 384–521-bit ECDSA keys cost about 280–540k.
  - That keeps the per-request proof at about 2^16–2^18 gates, or roughly 2.5–10 s on Android by ZKPassport's own
    estimates.
  - In Circom, ECDSA costs about 1.5M constraints. That is one reason Rarimo checks AA on chain instead.
  - The user taps the passport for every request.
- **Many documents have no AA.** No source gives a reliable share.
  - In the EU's 2017 interoperability test, 63% of 40 document models had AA and 90% had CA. The models were mostly EU.
  - ReadID scan data says US passports have neither [claim]. Germany's specimen had CA only [reported].
  - My estimate: AA in roughly 55–75% of issuing countries (low confidence). Many users, including everyone with a
    US passport, will get "no chip proof".
- **No open project proves chip presence privately today.**
  - **Rarimo** checks AA once, at registration. The check runs on chain, with the raw AA public key in the
    transaction data, and a hash of that key is the global "passport key". Anyone who holds the chip data can find
    that record.
  - **ZKPassport** at `c52f5ef`: the iOS AA call is commented out and uses a hard-coded challenge. The Android reader
    never runs AA. The circuits ignore DG15.
  - **Self** runs CA on Android but does not use the result, and has no AA in its circuits.
- **Design rules that matter as much as the cryptography:**
  1. If a document has DG15, the proof must include AA. Otherwise someone holding a copy simply skips AA.
  2. A later AA proof can take back an identifier that a copy-holder claimed first in a scope.
  3. Explain the remaining risk in plain words (§5).

**Recommendation, in short:** build per-request AA inside the circuit, RSA first, then ECDSA. Make the result field
and the "DG15 means AA is required" rule part of the canister API from phase 1. Do not build CA into proofs. Ask the
maintainer for a written R5 note: CA cannot be attested to a third party, so the result reports only AA or none.
§6 ranks the steps.

---

## 1. The mechanisms, and whether a third party can verify them

ICAO Doc 9303 Part 11 is cited from the Eighth Edition (2021), consolidated text with Amendment No. 2 (page marks
"23/2/26 No. 2"): https://www.icao.int/sites/default/files/publications/DocSeries/9303_p11_cons_en.pdf. BSI TR-03110
is v2.20/2.21: https://www.bsi.bund.de/dok/TR-03110-en.

### 1.1 Overview

| Mechanism | What the chip does | Transcript a third party can verify? | Why |
|---|---|---|---|
| **Passive Authentication** (§5.1) | Nothing live. The state signed the data at issue (SOD). | Yes, but it proves the data, not the chip | A copy of DG1/DG2/SOD passes. ICAO Table 1 (§3): "Does not prevent an exact copy or IC substitution" [fact]. |
| **Active Authentication** (§6.1) | Signs the terminal's 8-byte nonce with a private key held only in the chip (RSA ISO/IEC 9796-2 or ECDSA). | **Yes** | It is an ordinary digital signature, checkable with the public key in DG15, and DG15 is signed through the SOD. ICAO Appendix C ("Challenge Semantics") says such signatures give "a transferable proof of authenticity" [fact]. |
| **Chip Authentication v1** (§6.2) | Static-ephemeral (EC)DH with the terminal. New session keys follow. | **No** | ICAO §6.2: "transcripts produced by this protocol are non-transferable" [fact]. The phone knows its ephemeral secret, so it can compute every value the chip would send. |
| **PACE / PACE-CAM** (§4.4, §4.4.3.5) | Password-based key agreement. With CAM, the chip also sends encrypted "Chip Authentication Data". | **No** | The phone knows the password and its own ephemeral keys, so it can simulate the whole run (§1.4). |
| **Terminal Authentication** (§7.1, TR-03110) | Checks the *terminal's* certificate chain before releasing fingerprints or irises. | Not applicable | It authenticates the terminal to the chip, the wrong direction. It also needs government-issued terminal certificates, which we cannot get. |
| **CA v2 / CA v3 with Pseudonymous Signature** (TR-03110-2 §3.4, §3.5) | eIDAS tokens (some national eID cards), not passports. | CA3's PSA signs only the chip's own ephemeral key | Both need Terminal Authentication v2 first, so an authorised terminal certificate. TR-03110-2 §1.1: ICAO-compliant documents use CA *version 1* [fact]. |

### 1.2 Active Authentication in detail (§6.1)

- **Protocol.** One ISO 7816-4 `INTERNAL AUTHENTICATE` command (INS `0x88`, P1/P2 `0x0000`). The data field is
  RND.IFD and the response is the signature σ (§6.1.3). If secure messaging is running, AA is sent through it (§6.1.1).
  ICAO's worked example sends `00 88 00 00 08 <RND.IFD> 00` (Appendix F) [fact].
- **Challenge.** RND.IFD "MUST be 8 bytes", and nonces must not be reused, e.g. not the BAC/PACE nonce (§6.1.2.1)
  [fact].
- **RSA (§6.1.2.2).**
  - Signature scheme: ISO/IEC 9796-2 Digital Signature scheme 1, with partial message recovery. Let k be the key
    length in bits and Lh the hash length in bits.
  - The chip builds M = M1 ‖ M2. M1 is a chip-generated nonce of c − 4 bits, where c = k − Lh − 8t − 4. M2 is the
    terminal's 8-byte challenge.
  - The chip computes F = `6A` ‖ M1 ‖ H(M) ‖ trailer and signs F. M2 is not returned.
  - Trailer: `BC` for SHA-1 (t = 1), or two bytes for SHA-2: `38CC` SHA-224, `34CC` SHA-256, `36CC` SHA-384,
    `35CC` SHA-512 (t = 2). Only these five hashes are allowed [fact].
  - Worked example (Appendix F): RSA-1024/SHA-1 gives c = 852 bits and M1 = 848 bits = 106 bytes, so SHA-1 runs
    over 114 bytes [fact].
  - Verifying means computing σ^e mod n, parsing header, M1, digest and trailer, then checking
    H(M1 ‖ challenge) = digest.
- **ECDSA (§6.1.2.3).**
  - Plain signature format (TR-03111), prime curves, uncompressed points. The message is RND.IFD itself (hashed).
  - Allowed hashes: SHA-224/256/384/512. "RIPEMD-160 and SHA-1 SHALL NOT be used" [fact].
  - Real documents break this rule. In the EU 2017 test, 2 of 8 ECDSA-AA models used SHA-1. Rarimo deploys ECDSA AA
    with a 160-bit hash: `README.md` of `passport-zk-circuits-noir` (types 20/21), and
    `contracts/passport/authenticators/PECDSASHA1Authenticator.sol` [fact].
- **Keys.**
  - DG15 holds `ActiveAuthenticationPublicKeyInfo ::= SubjectPublicKeyInfo` (RFC 5280, DER; §6.1.5).
  - Its hash is in the SOD, so Passive Authentication covers it (§6.1, §6.1.6).
  - AA keys above 1,848 bits (3DES secure messaging) or 1,792 bits (AES) need extended-length APDUs (§6.1.4 note)
    [fact]. This matters for Australian passports; see §2.
- **AA OID in DG14.** If AA uses ECDSA, DG14 must contain `ActiveAuthenticationInfo { protocol
  id-icao-mrtd-security-aaProtocolObject, version 1, signatureAlgorithm }`, with the OID `{id-icao-mrtd-security 5}`
  (§9.2.4). That OID is `2.23.136.1.1.5`, as coded in ZKPassport's reader:
  `ios/PassportReader/Sources/PassportReader/DataGroups/SecurityInfo.swift:7` [fact]. The `signatureAlgorithm` names
  the ECDSA hash. For RSA the trailer carries the hash, so no SecurityInfo is needed.
- **Support signal.** "Support of Active Authentication is indicated by the presence of EF.DG15" (§6) [fact]. A
  circuit can use this: if the SOD lists a DG15 hash, the document supports AA.
- **Can the phone forge it? No.** Without the chip's private key, the phone cannot produce σ for a challenge it did
  not choose.
- **Known attacks on ISO 9796-2 scheme 1 do not appear to apply.** These attacks (Coron–Naccache–Stern 1999;
  Coron–Naccache–Tibouchi–Weinmann 2009, https://eprint.iacr.org/2009/203) are existential forgeries that combine
  signatures on messages the attacker chose. In AA the chip picks M1 at random and the attacker controls only 8
  bytes, so I see no way to apply them [inference]. I found no published practical AA forgery.
- **Privacy flip side.** Because the signature is transferable, ICAO Appendix C warns that AA lets anyone prove *where
  and when* a chip was seen, which enables tracking [fact]. **So σ must never leave the phone.** Anyone holding the
  same passport's DG15 could check σ against the public challenge and identify the chip [inference].

### 1.3 Chip Authentication v1 (§6.2) and why it proves nothing to a third party

- **Protocol.**
  - The chip sends its static DH/ECDH public key PK_IC (from DG14, `ChipAuthenticationPublicKeyInfo`).
  - The terminal sends an ephemeral PK_IFD.
  - Both compute K = KA(SK_IC, PK_IFD) = KA(SK_IFD, PK_IC) and restart secure messaging with keys derived from K
    (§6.2.1–6.2.2).
  - OIDs: `id-CA-DH-*` and `id-CA-ECDH-*`, with 3DES or AES-128/192/256 (Tables 5–6).
  - APDUs: `MSE:Set KAT` (3DES only), or `MSE:Set AT` + `GENERAL AUTHENTICATE` (§6.2.4).
- **The chip sends nothing that depends on K.**
  - The `MSE:Set KAT` response data is "Absent" (§6.2.4.1).
  - TR-03110-3 §B.2 says the nonce and authentication token in the CA response "MUST be provided for version 2 but
    MUST NOT be provided for version 1" [fact].
  - The only proof of the chip is that later secure-messaging replies decrypt and verify under K.
- **Why a third party cannot be convinced.**
  - The phone chose SK_IFD, so it knows K and could have written every protected reply itself.
  - A canister that trusts "the app says CA succeeded" trusts the app, and R3 rules out app attestation.
  - ICAO §6.2 lists non-transferability as a design goal, to stop the tracking problem of Appendix C [fact].
- **Tricks considered and rejected** [inference]:
  - *Commit, then reveal the terminal key.* The canister picks SK_IFD and reveals it only after the phone has
    committed to the chip's replies. This fails for CA v1: the chip says nothing before secure messaging, and the
    phone cannot send a valid secure-messaging command without K. It would work with CA v2's token, but CA v2 needs
    Terminal Authentication v2, so not for passports.
  - *Hidden ephemeral key, e.g. a hash-to-curve point.* No party could then talk to the chip at all.
  - *MPC or TEE "notary" holding part of the session key, TLSNotary-style.* Suggested in
    https://github.com/selfxyz/self/issues/477. It needs a non-colluding server, which R18 forbids, and adds a trust
    assumption. A canister cannot keep a key share secret from node providers.

### 1.4 PACE, including PACE-CAM (§4.4)

- **PACE.** PACE derives K_π from the MRZ or CAN, runs generic or integrated mapping, an anonymous DH, and
  authentication tokens (§4.4.1).
- **PACE-CAM.** It adds step 4: the chip sends A_IC = E(KS_Enc, CA_IC) with CA_IC = SK_IC⁻¹ · SK_Map,IC mod p. The
  terminal checks PK_Map,IC = KA(CA_IC, PK_IC) (§4.4.3.5.1–4.4.3.5.2) [fact].
- **Why it is not transferable** [inference, simple algebra]:
  - Anyone can make a pair that passes the check. Pick a random a, set PK_Map,IC := a·PK_IC and CA_IC := a.
  - The phone knows the password (hence the nonce s) and its own mapping and DH secrets. So it can compute every
    session key, token and ciphertext of a fake run without the chip.
  - Like CA, PACE-CAM convinces only the party running it.
- **It is also rare.** In the EU 2017 test, 0 of 25 official documents supported PACE-CAM, against 8 of 15
  non-official samples (JRC report, Annex B.6.1) [fact]. Report:
  https://publications.jrc.ec.europa.eu/repository/bitstream/JRC111515/interopreport_04-01-2019.pdf

### 1.5 EAC Terminal Authentication (§7.1; TR-03110)

- It is "a two move challenge-response protocol that provides explicit unilateral authentication of the terminal"
  (§7.1) [fact].
- It unlocks secondary biometrics for authorised inspection systems, with certificates from the issuing state's
  CVCA → document verifier chain.
- It proves nothing about the chip to anyone, and we have no terminal certificates. Not usable.

### 1.6 CA v3, Pseudonymous Signatures and Restricted Identification (TR-03110-2)

- TR-03110-2 §3.5 defines CA3 as an ephemeral key agreement followed by **Pseudonymous Signature Authentication**: the
  token signs its ephemeral public key under a group key with sector-specific pseudonyms. It describes this as
  "message-deniable" [fact].
- Even where it exists, it is not usable for us [fact for the requirements; inference for the conclusion]:
  - it requires Terminal Authentication v2 first (§3.5.1);
  - it is defined for eIDAS tokens, not ICAO passports;
  - the signed message is chosen by the chip, so it cannot carry our nonce.
- Restricted Identification also needs TA2 and government sector keys.
- **Conclusion:** none of these is available to an app talking to a passport.

---

## 2. How many documents support AA, CA, both or neither

No source gives a complete AA-versus-CA split by country, and none weights by population. The best data:

| Source | What it says | Solidity |
|---|---|---|
| **EU 2017 interoperability test** (JRC, Annex B.7–B.8): 40 document models, 25 official, mostly EU | **AA in about 63% of models. CA in about 90%.** AA split: RSA 9796-2 17/25 (68%), ECDSA 8/25 (32%). RSA hash: SHA-1 12/17, SHA-256 3/17. RSA AA key typically **1,536 bits (≈77%)**, range 1,024–2,048. ECDSA keys 192–384 bits, half NIST and half Brainpool. ECDSA hash: SHA-256 3/8, SHA-384 2/8, SHA-1 2/8, SHA-224 1/8. CA mostly ECDH (33/40); 63% of CA OIDs used 3DES. [fact] | Medium. Test samples, not documents in circulation; 2017. |
| **Signicat/ReadID scan data to 26 May 2025** (https://www.signicat.com/blog/cloning-detection-in-different-countries) | "Cloning detection is quite common". The US "appear not to have cloning detection at all". UK 76%. AA and CA are counted **together**. [claim] | Medium. One vendor's scan logs. |
| **Japan, MOFA ePassport Protection Profile v2.10, 24 Jan 2022** (https://www.ipa.go.jp/en/security/jisec/pps/c0738_epp.pdf, FCS_COP.1a/1h) | AA by **ECDSA only**: 384-bit NIST with SHA-384, or 512-bit Brainpool / 521-bit NIST with SHA-512. [fact] | High, for chips certified to it. |
| **Canada** (https://www.canada.ca/en/news/archive/2014/05/technical-information-about-canadian-epassport.html, archived 2016) | "active authentication (AA) is implemented". CA not mentioned. [fact] | High for AA. |
| **Frontex 2011 survey of EU states** (https://www.frontex.europa.eu/assets/Publications/Research/Operational_and_Technical_Security_of_Electronic_Pasports.pdf) | AA: 6 states yes, 4 no, 5 no answer. Germany's specimen: no AA, CA yes. [reported by the delegated search; not re-checked by me] | Low to medium (old). |
| **Reader-library issues** (AndyQ/NFCPassportReader #113, #174, #194, #223) | Norway, Finland, Netherlands have AA. Australia has long AA keys that need extended-length APDUs. Recent Chinese passports have AA. [claim, single users; not re-checked] | Low to medium. |
| **ZKPassport** issue #180 (https://github.com/zkpassport/zkpassport-packages/issues/180, open, May 2026) | Australian passports fail to scan, probably "missing extended-length APDU support for long AA keys (DG15)". [claim] | Medium. |
| **Rarimo circuit catalogue** (`contracts/passport/verifiers2/noir`, 77 register circuits) | 35 with RSA AA, 7 with ECDSA AA (secp256r1/SHA-1, brainpoolP256r1/SHA-1, brainpoolP320r1/SHA-256, secp384r1/SHA-384), 34 marked `_NA` (no AA), 1 ID card. [fact: counted locally; types decoded from the `passport-zk-circuits-noir` README] | Counts document *configurations* Rarimo met, not users. |
| **Rarimo deployment** (`deploy/2_registration.migration.ts:63-70`) | On-chain RSA AA checks deployed for **e = 65537 and e = 3**, each with SHA-1 and SHA-2, plus a no-AA dispatcher and one ECDSA (brainpoolP256r1 + SHA-1) dispatcher [fact]. | Shows that e = 3 AA keys exist in the field [inference]. |

**Statements from the other projects** [claim]:

- **Rarimo:** "Only passports with Active Authentication support recovery at the moment"
  (https://github.com/rarimo/docs/blob/HEAD/docs/zk-passport/overview.mdx, line 75). A `NoAARecovery` module for
  no-AA documents is an *open* PR, https://github.com/rarimo/passport-contracts/pull/62 (5 Nov 2026).
- **Self (Mar 2025):** "we're only using passive authentication … actively working on supporting Active
  Authentication" (https://github.com/selfxyz/self/issues/477). In the same thread a user says their country dropped
  AA from new passports, without naming it.
- **ZKPassport:** a Jan 2025 thread on the identifier (https://github.com/zkpassport/zkpassport-sdk/issues/8)
  discusses AA and CA, with no numbers.

**My estimate [inference, low confidence]:**

- AA in roughly **55–75% of issuing countries**.
- CA in about 35–45 countries (EU, EEA, Switzerland and other EAC adopters).
- A few countries have neither, but they include the **United States**, a large share of passport holders.
- An AA-only product would leave out all US passports and roughly a third to a half of EU passports (Frontex: 4 of 10
  answering states without AA; JRC: 37% of models). Germany, the EU's largest issuer, had no AA in the specimen
  tested.

**Practical catches:**

- Long RSA AA keys need extended-length APDUs. Android exposes `IsoDep.isExtendedLengthApduSupported()`
  (https://developer.android.com/reference/android/nfc/tech/IsoDep#isExtendedLengthApduSupported()), and support
  varies by phone [inference].
- ECDSA AA appears with SHA-1, against ICAO's rule.
- Japan uses only large ECDSA curves.

All three go into the coverage matrix.

**Get real numbers in phase 0:**

1. Add columns "DG15 present / AA algorithm and key size / DG14 CA OIDs / AA succeeded on device X" to the coverage
   matrix (BRIEF §4.1).
2. Count Rarimo's on-chain registrations by `dataType`: `P_NO_AA` against the RSA/ECDSA types. It is public data on
   Gnosis. The delegated search could not reach an explorer, so this is still to do.

---

## 3. What the existing projects actually do with AA and CA

### 3.1 Rarimo: AA checked once, on chain, with the AA public key revealed

- **What the circuit proves.** The register circuit proves that DG15 belongs to a valid passport and outputs
  `dg15PubKeyHash` as a public signal:
  - Circom: `circuits/identityManagement/identity.circom:15`, `registerIdentityBuilder.circom:120`.
  - Noir: `noir_dl_lib/src/not_passports_zk_circuits.nr`, `extract_dg15_pk_hash`.
  - The README says it plainly: "the active authentication signature verification is handled by the smart contract,
    while circuits prove that a specific public key is present into a valid passport" (`README.md:68`) [fact].
- **What the contract does.** `Registration2._passportValidation` does the rest
  (`contracts/registration/Registration2.sol:441-455`):
  - `getPassportChallenge(identityKey)`: the challenge is **the last 8 bytes of the user's identity key**
    (`PRSASHADispatcher.sol:39`, `PECDSASHA1Dispatcher.sol:47`).
  - `getPassportKey(publicKey)`: the **"passport key" is a Poseidon hash of the AA public key** itself
    (`hash1024Strict` / `hash512`, `PRSASHADispatcher.sol:52-53`, `PECDSASHA1Dispatcher.sol:60-61`). For no-AA
    documents it is the passport hash (`PNOAADispatcher.sol:32`).
  - It verifies the AA signature on chain:
    - RSA: `PRSASHAAuthenticator.sol:30-59` decrypts σ with the modulus from calldata, takes the digest, and compares
      it with SHA-1/SHA-256(M1 ‖ challenge).
    - ECDSA: `PECDSASHA1Authenticator.sol:26` uses brainpoolP256r1 over SHA-1(challenge).
    - The RSA path does not check the `6A` header or the trailer value. I see no practical forgery from this
      [inference], but our circuit should check both.
  - It stores keccak(σ) so the same signature cannot be reused (`_useSignature`, `Registration2.sol:305-315`).
- **Consequences** [fact, inference for the privacy point]:
  - The **raw AA public key goes on chain** in the `Passport.publicKey` calldata, and the passport key (a hash of it)
    is the uniqueness key in `StateKeeper`. Anyone who once read the chip can compute it and find the registration.
  - AA binds the chip **once** to the user's identity key. Later "query" proofs only show knowledge of `skIdentity`
    (`circuits/identityManagement/queryIdentity.circom`). That is option 4b below.
  - Revoking or moving an identity needs AA: `require(passport_.dataType != P_NO_AA, "can't revoke without AA")`
    (`Registration2.sol:193`).
- **The Android app** (`rarime-android-app`,
  `app/src/main/java/com/rarilabs/rarime/modules/passportScan/nfc/NfcUseCase.kt:257-271`) runs JMRTD `doAA` with the
  profile's `registrationChallenge`. It never runs CA: `isChipAuth = false` (`util/ParseEDocument.kt:60`) [fact].
- **The newer "light" registration in `rarime-rn-sdk`** is a different model:
  - It sends the SOD, signed attributes, DG15 and AA signature to Rarimo's server at
    `/integrations/incognito-light-registrator/v1/registerid` (`src/Rarime.ts:344-377`). The server signs, and
    `RegistrationSimple` accepts that server signature (`contracts/registration/RegistrationSimple.sol:75-80`).
  - `incognito-light-registrator` (`internal/service/api/handlers/registerID.go:64-101`) stores the AA signature,
    DG15 and raw SOD in its database.
  - I found no code there that verifies the AA signature [fact from a code search; absence is not proof].
  - This is the opposite of R1 and R18.

### 3.2 ZKPassport: passive authentication only

- **Circuits** (`zkpassport/circuits@2e0bcec`, 18 Nov 2026) [fact]:
  - No reference to DG15, DG14 or AA anywhere in `src/noir`.
  - The unique identifier comes from a "private nullifier", `Poseidon2(DG1, eContent, SOD signature)`
    (`src/noir/lib/commitment/common/src/lib.nr:264-294`). Anyone holding a copy of the chip data can compute it.
  - The base proofs output a `verification_method`: `VERIFICATION_METHOD_ICAO_CHIP = 100`, or 200/201 for "attested
    capture" (`src/noir/lib/utils/src/constants.nr:162-172`). Nothing records AA.
  - A new `oprf-auth` circuit (`src/noir/bin/oprf-auth/src/main.nr`) makes a blinded query from the private
    nullifier. This suggests they are moving to OPRF-keyed identifiers [inference]; see §4.5.
- **iOS app** (`mobile-app@c52f5ef`, local copy at `/home/user/dev/zkpassport-build/src/mobile-app`) [fact]:
  - The AA call is commented out:
    `ios/PassportReader/Sources/PassportReader/PassportReader.swift:685`
    (`//try await doActiveAuthenticationIfNeccessary(...)`).
  - The function itself uses a **hard-coded challenge** `000000006502d67b`, with the random line commented out
    (`:711-723`).
  - An AA verifier exists in `NFCPassportModel.swift:317-405`, but nothing in the proof depends on it.
- **Android app** (same commit): `modules/native-passport-reader/android/src/main/java/com/passportreader/PassportReaderModule.kt`
  reads DG14 and DG15 (`:1530-1531`) and runs PACE (`:1378`), but calls neither `doAA` nor `doEACCA` [fact].
- **Bottom line:** this confirms BRIEF §2. A proof can be made from a copy of DG1, SOD (and DG2).

### 3.3 Self: CA on Android, result unused; no AA

- **SDK.** `packages/kmp-sdk/shared/src/androidMain/kotlin/xyz/self/sdk/handlers/NfcBridgeHandler.kt:253-256, 354-381`
  runs JMRTD `doEACCA` from DG14 and returns a `chipAuthSucceeded` flag (`:463`) [fact].
- **App.** It drops that flag and the AA flag: `app/src/integrations/nfc/nfcScanner.ts:203-205` has them commented
  out. Self's own audit plan asks whether chip and passive authentication are "dead code"
  (`specs/projects/sdk/workstreams/audits/plans/AUD-01-nfc-chip-reading-flow.md`, Q1) [fact].
- **Circuits.** The nullifier is `PackBytesAndPoseidon(signedAttrShaBytes)`
  (`circuits/circuits/register/register.circom:212`), which is deterministic from the passport data. There is no AA
  [fact].
- **Their reasoning.** Self's docs, quoted in https://github.com/selfxyz/self/issues/477, say CA "can't be used to
  craft signatures because its all messages are repudiable" [claim, matches §1.3].

### 3.4 Others

- No other open project I found proves AA inside a ZK circuit.
- JMRTD (used by Rarimo and Self on Android) implements `doAA` and `doEACCA`, but only for checks on the phone.

---

## 4. Design options for us

**Threat model.** The attacker holds a full copy of DG1, DG2, DG14, DG15 and the SOD, and knows the MRZ, but does not
hold the chip. Examples: a hotel or airline that scanned the passport, a malicious app, a data leak.

### 4.0 Baseline, rejected: verify AA in the canister

The Rarimo approach: send DG15 and σ, and check them in the canister.

- Cheapest to prove.
- But the canister learns the chip's public key, a permanent global identifier, which breaks R5's unlinkability and
  BRIEF §4.5.
- Anyone holding chip data could re-identify every request.

### 4.1 Option a: AA verified in the circuit, in every per-request proof

**What the per-request proof shows:**

1. The document commitment it opens (from the cached document-level proofs or from a registry leaf) contains
   H(DG15), or the parsed AA key, under a salt. The SOD chain covers that commitment.
2. `challenge = first 8 bytes of H("…/aa/v1" ‖ nonce ‖ canister_id ‖ scope ‖ requester ‖ expiry ‖ request_id)`,
   where every value after the tag is a public input that the canister checks against its stored request (R4).
3. The AA signature (a private witness) is valid for the challenge under the DG15 key:
   - RSA: σ^e mod n gives `6A` ‖ M1 ‖ D ‖ trailer, with D = H(M1 ‖ challenge) and the hash chosen by the trailer.
   - ECDSA: (r, s) is valid for H(challenge) on the DG15 curve.
4. The usual facts, the per-scope nullifier and the binding.

**Soundness against the copy-holder:**

- They cannot produce σ for a fresh challenge the canister chose, so they cannot get `aa`.
- **They could still make a passive-only proof**, unless the circuit enforces the rule below.
- **Rule: if the SOD lists a DG15 hash, the passive-only path is invalid** (§1.2: DG15 present means AA is
  supported). With that rule, a copy of an AA document yields *no valid proof at all*.
  - Implementing it needs the document-level circuit to output a `has_dg15` bit. Proving that the DG list in eContent
    has no tag 15 means parsing every entry. ZKPassport already parses eContent to find DG1/DG2, so this is modest
    extra work [inference].
- **Exception:** chips with DG15 whose AA fails on some phones (long keys, no extended APDUs; §2). Allow an explicit
  `aa_skipped` result that requesters may refuse, rather than silently downgrading.
- **Relay, not prevented:** someone holding the open passport (so knowing the MRZ or CAN) can make it answer *their*
  request while they hold it. AA proves the chip was present, not who held it. A short expiry narrows the window
  [inference].

**Privacy:**

- The canister learns the per-scope nullifier, the disclosed facts and `chip_auth`. It learns nothing about DG15 or σ.
- Leak to manage: if each AA algorithm has its own circuit, the circuit identity tells the canister the document's AA
  family (RSA-1536/SHA-1, ECDSA-P384 …), which narrows the country. Fixes: recursion (ZKPassport's outer proof hides
  the inner circuit ids), a small number of padded "universal" circuits, or accepting the leak and documenting it
  [inference].
- Cross-scope linkability is no worse than without AA (§4.5).

**Proving cost** [inference; scaled from sizes in ZKPassport's circuit manifest
`/home/user/dev/zkpassport-build/src/mobile-app/tests/fixtures/circuit-manifest.json`, v0.7.0, UltraHonk "size"]:

| ZKPassport circuit (verifies one DSC signature over ≤256-byte signed attributes, plus commitments), `tbs_700` | Size (gates) |
|---|---|
| RSA-1024 PKCS#1 + SHA-256 | 58,788 |
| RSA-1024 + SHA-1 | 100,826 |
| RSA-2048 + SHA-256 | 89,540 |
| RSA-2048 + SHA-1 | 131,578 |
| RSA-3072 / 4096 + SHA-256 (tbs_1000) | 126,805 / 175,426 |
| ECDSA P-256 + SHA-256 (brainpoolP256r1 is exactly the same) | 150,598 |
| ECDSA P-256 + SHA-1 | 192,625 |
| ECDSA P-384 + SHA-384 | 347,909 |
| ECDSA P-521 + SHA-512 / brainpoolP512r1 + SHA-512 | 544,964 / 534,316 |
| for scale: `disclose_flags` / `compare_age` / `bind` | 4,593 / 10,817 / 17,332 |

Reading the table:

- Going from RSA-1024 to RSA-2048 adds about 31k gates.
- SHA-1 (written in Noir, not a backend black box) adds about 42k gates for 5 blocks, so roughly 8k per block.
- P-256 and brainpoolP256r1 cost the same. Both use non-native `bigcurve` arithmetic; the circuits do not use Noir's
  secp256r1 black box (`src/noir/lib/sig-check/ecdsa/src/lib.nr:79-106`).
- For comparison, `noir_rsa` itself publishes "circuit size" 2,204 (1024-bit) and 7,131 (2048-bit) per signature
  (https://github.com/zkpassport/noir_rsa). That is probably a smaller unit or an older version, so I use the
  manifest numbers.

An AA check is one signature verification over a 2–4-block message (RSA) or a 1-block message (ECDSA), so:

| AA variant | Estimated added gates | Note |
|---|---|---|
| RSA-1024, SHA-1 (114-byte message, 2 blocks) | ~35–55k | ICAO's worked example |
| RSA-1536, SHA-1 (3 blocks) | ~50–70k | most common AA key in JRC 2017; ZKPassport has no 1536 circuit, so this is interpolated |
| RSA-2048, SHA-256 / SHA-1 (4 blocks) | ~50–65k / ~75–95k | needs extended APDUs on many chips |
| ECDSA P-256 / brainpoolP256r1, SHA-256 or SHA-1 | ~120–150k | 1 hash block |
| ECDSA P-384 (SHA-384), brainpoolP320r1 | ~250–300k | Japan (P-384) |
| ECDSA P-521 / brainpoolP512r1 (SHA-512) | ~450–520k | Japan |

- **Per-request circuit.** Add about 10–30k for disclosure, nullifier, binding and the commitment opening. That gives
  about **2^16–2^17 gates for RSA AA, 2^18 for 256-bit ECDSA, and 2^19–2^20 for Japan.**
- **Time.** ZKPassport's own Android estimates before their ×2 safety factor (`src/lib/index.ts:521-540`) are
  2^16 ≈ 2.5 s, 2^17 ≈ 5 s, 2^18 ≈ 10 s, 2^19 ≈ 20 s [claim]. Their low-memory prover is used from 2^18 gates on phones
  under 4 GB (`:331-336`).
- **Where the AA check goes.** Put it in the per-request circuit itself, not as an extra inner proof under a
  recursive outer proof. In ZKPassport's design each extra inner proof adds about 0.77M gates to the outer proof
  (`outer_count_N` sizes in the manifest), which is why they prove that part in the cloud [fact for sizes, inference
  for the advice].
- **Circom/Groth16, for the proof-stack decision.**
  - RSA-2048 modexp takes about 155k R1CS constraints (zkLogin paper, https://arxiv.org/pdf/2401.11735).
  - SHA-256 takes about 30k constraints per block (https://medium.com/casperblockchain/circom-sha256-15c77bb1b7aa).
  - ECDSA verification takes about 1.5M constraints, or about 400k with out-of-circuit tricks (secp256k1,
    https://ethresear.ch/t/efficient-ecdsa-signature-verification-using-circom/13629).
  - So RSA AA is fine in Circom (~200–300k), but ECDSA AA is heavy there. This favours Noir/UltraHonk if ECDSA AA is
    in scope [inference].
- **Canister cost.** Unchanged: still one proof per request. The challenge is derived in the circuit from public
  inputs the canister already checks.

**UX:**

- The user taps the passport for **every** request.
- With document data cached (R1, opt-in, encrypted), the tap is only BAC/PACE plus one `INTERNAL AUTHENTICATE`. It
  should take a few seconds, but measure it [inference].
- BAC/PACE needs the MRZ (or CAN) each time, so the app either stores it encrypted with consent or asks for it again.
- **DG15 is never re-read from the chip; the cached copy is enough.** A signature that verifies under the cached DG15
  key proves the same chip answered [inference].

### 4.2 Option b: AA once at registration, then prove knowledge of a committed secret

**Flow:**

1. **Registration.** The user creates a secret `s` on the phone (a field element, encrypted at rest with a Keystore
   key).
2. The canister issues a one-time nonce.
3. The AA challenge is the first 8 bytes of H(nonce ‖ C), where C = commit(s, document commitment).
4. The registration proof checks the full chain plus AA in the circuit and outputs C plus a document-unique
   registration tag. The canister inserts C into a Merkle tree and records the tag.
5. **Per request.** The proof shows membership of C, knowledge of `s`, the disclosed facts and the per-scope
   nullifier. No chip is needed. This is Rarimo's model (§3.1), with the AA key kept private.

**What it loses:**

- **Freshness.** A request proof now means "this passport's chip was present *at registration*, and the prover holds
  the enrolled secret". Whoever copies `s` (malware, a backup, a stolen unlocked phone) can prove without the passport.
  Someone who later loses the passport keeps proving.
- **State and recovery.** The canister must keep a registry and a uniqueness tag per document. It also needs a
  recovery path for a lost phone:
  - Rarimo needs AA to revoke, and has an open PR for no-AA documents (§2).
  - Without AA, anyone holding a copy can "recover", so take over, a registration.
- **A membership oracle.** The uniqueness tag must be deterministic per document, so anyone holding the chip data can
  compute it and learn *whether and when* a passport was registered [inference].

**What it gains:**

- No tap per request.
- Small per-request proofs (2^14–2^16), the same for every document type, so circuit choice leaks nothing.
- It suits the split-circuit plan (BRIEF §4.3). The canister verifies the heavy document-level proofs once.
  - Without a registry or recursion, it would see the same cached document-level proof outputs on every request,
    which would link a user's requests across scopes [inference; point this out to the proof-stack workstream].

**Against the copy-holder:** they cannot register an AA document as `aa`. With the §4.1 rule ("DG15 present means AA
is required"), they cannot register it at all.

### 4.3 Option c: other ideas, and whether real passports support them

| Idea | Verdict | Why |
|---|---|---|
| **Hybrid: register with AA (b), and optionally require fresh AA per scope (a)** | **Recommended if the proof-stack work picks a registry design** | The requester chooses `min_chip_auth = aa_fresh` (tap needed) or accepts `aa_at_registration`. The per-request circuit can include AA only when asked: the AA key sits in the registry leaf, hidden. |
| Report CA as `ca` on the app's word | Reject | Not sound: a modified app can lie (§1.3). R3 rules out attestation, and attestation would not fix it anyway. |
| CA "with signature" / CA v3 PSA / Restricted Identification | Not available | eIDAS-token protocols behind Terminal Authentication v2. Passports use CA v1 (TR-03110-2 §1.1). |
| PACE-CAM tricks | Not available | Not transferable (§1.4). 0/25 official documents had it in 2017. |
| Commit-then-reveal CA, hash-to-curve terminal keys | Does not work | CA v1 gives no chip output before secure messaging (§1.3). |
| CA through MPC or a TEE notary | Reject for v0.1 | Needs a server (R18) and a non-collusion trust assumption. |
| Verify AA in the canister with DG15 revealed | Reject | §4.0: linkable. |
| Batch: one tap answers several pending requests | Possible later | The challenge could commit to a Merkle root of several request digests. Adds complexity; not needed now. |

### 4.4 The 8-byte challenge: is 64 bits enough, and who picks it?

- **The canister picks it.** It uses `raw_rand` from the management canister at `create_request`, after the request
  fields are fixed.
  - Not the requester: a requester who could choose the nonce could pick a challenge the attacker already holds a
    signature for.
  - Not the phone: the prover is the party we do not trust.
  - The chip's own nonce (M1 in RSA) does not help freshness. Only M2, the challenge, does [inference].
- **Construction.** `challenge = SHA-256("ic-passport-proof/aa/v1" ‖ request digest)[0..8]`, where the request digest
  covers nonce, canister id, scope, requester, expiry and request id.
  - Computed in the circuit from the R4 public inputs, so the canister needs no extra field. SHA-256 is a cheap black
    box in UltraHonk.
  - One-time: the canister marks the request used and never issues the same nonce.
  - ICAO also forbids reusing the BAC/PACE nonce for AA (§6.1.2.1).
- **Why 64 bits is enough** [inference]:
  - The only attack left is *pre-collection*: someone with temporary access to the open passport has the chip sign N
    challenges of their choice, then hopes a future challenge matches one.
  - Each new challenge is uniformly random to them, so over M requests the chance is at most N·M / 2^64.
  - With a million collected signatures (days of continuous chip access) and a million requests, that is about
    5 × 10⁻⁸.
  - There is no offline grinding, because the nonce comes from the canister and every new request costs an update
    call.
  - A birthday attack does not apply: the attacker needs a match with a challenge they cannot influence.
- **Limits.** 64 bits does not stop relay (§4.1), and nothing about the challenge can. Keep `expiry` short (minutes).

### 4.5 A related gap: per-scope identifiers and holders of chip data

- R5 requires identifiers that cannot be linked across scopes. Against the canister, a hashed per-scope nullifier does
  that.
- Against **anyone holding the chip data**, it does not. ZKPassport's nullifier is Poseidon2 of DG1, eContent and the
  SOD signature; Self's is a hash of the signed attributes; Rarimo's passport key is a hash of the AA key. Each can be
  recomputed for any scope by whoever holds the data.
- AA does not change this: AA signatures are randomised (RSA M1, ECDSA k), so they cannot seed a deterministic secret
  [inference].
- The known fix is an OPRF-keyed identifier: a threshold key held outside the prover. It is suggested in
  zkpassport-sdk#8 (SyRA, https://eprint.iacr.org/2024/379), and ZKPassport's `oprf-auth` circuit points the same way.
- On the IC this needs research. As far as I know, vetKD derivation inputs are not hidden from the subnet, so it is not
  an OPRF as is [inference].
- Out of scope here, but it belongs in THREAT_MODEL.md next to the replay risk.

---

## 5. What the proof result should report, and the risk in plain words

**Result field (proposed):**

```
chip_auth : variant {
  aa_fresh;              // AA over THIS request's challenge, verified inside the proof
  aa_at_registration;    // only if the registry mode (4.2/4.3) is built; give the registration time
  none_unsupported;      // the document has no DG15 (proved in the circuit): it cannot do AA
  aa_skipped;            // the document has DG15 but this proof has no AA (only if the scope allows it)
}
```

- **Never report `ca`.** CA tells a third party nothing (§1.3). R5's "reports which one was used" can only mean AA or
  none. Ask the maintainer to accept this reading in writing.
- **Do not report the AA algorithm or key size.** That narrows the country.
- **`create_request` takes `min_chip_auth`**, and the canister rejects weaker proofs.
- **Nullifier rule:** store `chip_auth` with each (scope, nullifier). A later proof with a *stronger* `chip_auth` for
  the same nullifier may take over the record. That lets a real AA holder evict someone who used a copy of the data
  first [inference; design detail for phase 1].

**Residual risk, written for users and integrators:**

> **If your document has no Active Authentication** (for example US passports, and many EU passports and ID cards),
> the proof shows that your passport data is genuine and unchanged, but not that your passport was there.
>
> Anyone who once read your chip, or got a copy of its files, can make the same proof as you, for any request, until
> the passport expires. Such copies can come from a hotel or airline scanner, a border system, a data leak, or a
> dishonest app. They can also take your one identifier in a service before you do.
>
> Reading the chip needs the code printed in your passport, so a copier must once have had your passport open, or a
> copy of its files. A photo of the photo page is not enough. Software cannot fix this. A service that needs more must
> require Active Authentication, and accept that some people then cannot take part.
>
> **If your document has Active Authentication**, a copy of the files is not enough. The passport itself must be
> next to a phone when the request is answered. Someone who holds your open passport can still answer a request for
> themselves while they hold it: the check proves the chip was there, not who held it.

---

## 6. Recommendations, ranked by value and cost

| # | Do this | Value | Cost |
|---|---|---|---|
| 1 | **Fix the result and the policy in the API now.** `chip_auth` as in §5; `min_chip_auth` per request; "DG15 present means AA required" in the circuit, with an explicit `aa_skipped`; the nullifier upgrade rule; no `ca`. Put the §5 text in THREAT_MODEL.md and the user help. | High: closes the downgrade and squatting holes whatever circuits come later | Low: API and documentation, plus a `has_dg15` output in the document circuit |
| 2 | **Canister-chosen one-time nonce; 8-byte challenge derived in the circuit** (§4.4). Short expiries. | High: needed for R4 anyway; makes AA fresh | Low |
| 3 | **Per-request in-circuit RSA AA.** ISO 9796-2 scheme 1 with partial recovery, all five trailers, RSA-1024/1536/2048 (and e = 3 if real chips use it; Rarimo deploys it, §2). Check header and trailer. | High: RSA is about two thirds of AA document models (JRC 2017) | Medium: one circuit family, ~35–95k gates; fork `zkpassport/noir_rsa` + `noir-bignum` (Apache-2.0) for raw modexp |
| 4 | **Phase-0 measurements before building more.** Gate counts and Android time and RAM for the AA circuits on a 4 GB phone. NFC AA timing. Extended-length APDU support per test phone, including Australian documents. The AA columns in the coverage matrix. Rarimo's on-chain `P_NO_AA` share. | High: replaces my estimates with numbers | Low to medium |
| 5 | **ECDSA AA in the circuit.** P-256 and brainpoolP256r1 first (also with SHA-1, which real chips use), then P-384/SHA-384 and brainpoolP320r1, then 512/521-bit curves (Japan). | Medium: about a third of AA documents | Medium to high: 2^17–2^20 gates; Noir `noir-ecdsa`/`bigcurve`; check their licences |
| 6 | **Registry mode with AA at registration** (§4.2–4.3), offered as "no tap" for scopes that accept `aa_at_registration`. | Medium: better UX, smaller proofs; may be the clean fix for cross-scope linkability of cached proofs | Medium to high: registry, recovery, more API; decide together with the proof-stack workstream |
| 7 | **Do not put CA in proofs.** Optionally run CA on the phone later for stronger secure messaging. Record the rejected ideas (MPC/TEE notary, CA3/PSA, PACE-CAM, app attestation) in the decision record. | Low (avoids wasted work) | Low |
| 8 | **Research item:** OPRF-style identifiers against holders of chip data (§4.5). | Medium, long term | High, uncertain on the IC |

---

## 7. Open questions for the maintainer

1. R5 wording: accept that the result reports only AA or none, because CA cannot be attested to a canister?
2. Default policy: should "DG15 present means AA required" be the default (strong, but locks out phones that cannot do
   extended-length AA), or should `aa_skipped` be accepted unless the requester asks for more?
3. Per-request tap (a) or registration plus optional fresh AA (hybrid)? This depends on the proof-stack choice.

## 8. Sources and code read

**Specifications**
- ICAO Doc 9303-11, 8th ed. (consolidated, Amendment No. 2):
  https://www.icao.int/sites/default/files/publications/DocSeries/9303_p11_cons_en.pdf. Sections used: §3 Table 1;
  §4.4 (PACE, PACE-CAM 4.4.3.3.3, 4.4.3.5); §6; §6.1.1–6.1.6; §6.2–6.2.4; §7.1; §9.2.4; Appendix C; Appendix F.
- BSI TR-03110 Parts 1–3, v2.20/2.21: https://www.bsi.bund.de/dok/TR-03110-en. Part 2 §1.1, §3.4, §3.5; Part 3 §B.2.
- ISO/IEC 9796-2 is paywalled. The scheme is described from ICAO §6.1.2.2 and Appendix F.
- Japan MOFA ePassport PP v2.10 (2022): https://www.ipa.go.jp/en/security/jisec/pps/c0738_epp.pdf

**Data and literature**
- JRC, EU 2017 eMRTD Interoperability Test, Annex B.6–B.8:
  https://publications.jrc.ec.europa.eu/repository/bitstream/JRC111515/interopreport_04-01-2019.pdf
- Signicat/ReadID: https://www.signicat.com/blog/cloning-detection-in-different-countries
- Canada: https://www.canada.ca/en/news/archive/2014/05/technical-information-about-canadian-epassport.html
- Frontex 2011: https://www.frontex.europa.eu/assets/Publications/Research/Operational_and_Technical_Security_of_Electronic_Pasports.pdf
  (via the delegated search; not re-read by me)
- AndyQ/NFCPassportReader issues #113, #174, #194, #223 (via the delegated search; not re-read by me)
- Coron, Naccache, Tibouchi, Weinmann 2009: https://eprint.iacr.org/2009/203
- zkLogin: https://arxiv.org/pdf/2401.11735
- Circom ECDSA cost: https://ethresear.ch/t/efficient-ecdsa-signature-verification-using-circom/13629
- Circom SHA-256 cost: https://medium.com/casperblockchain/circom-sha256-15c77bb1b7aa
- SyRA: https://eprint.iacr.org/2024/379
- `noir_rsa` benchmarks: https://github.com/zkpassport/noir_rsa

**Code**

Read from shallow clones in the session scratchpad. Each link pins the commit read.

- Rarimo `passport-contracts` @ `49a66b38`: `contracts/registration/Registration2.sol`, `RegistrationSimple.sol`,
  `contracts/passport/dispatchers/*.sol`, `contracts/passport/authenticators/*.sol`, `contracts/passport/verifiers2/noir/`.
  https://github.com/rarimo/passport-contracts/tree/49a66b380b7e46a465f3623424b89440f63de50d
- Rarimo `passport-zk-circuits` @ `7e2c2e61`: `README.md`, `circuits/identityManagement/*.circom`.
  https://github.com/rarimo/passport-zk-circuits/tree/7e2c2e618e931aa080d5fbf1dbc4ecbd9c620dde
- Rarimo `passport-zk-circuits-noir` @ `475353c4`: `README.md`, `noir_dl_lib/src/not_passports_zk_circuits.nr`.
  https://github.com/rarimo/passport-zk-circuits-noir/tree/475353c42a818d8a0e9670a46ec7cc8194a8ab7e
- Rarimo `rarime-rn-sdk` @ `29b80fd3`: `src/Rarime.ts`, `src/RarimePassport.ts`.
  https://github.com/rarimo/rarime-rn-sdk/tree/29b80fd3546759f72d18a98f52f8dfb880f32384
- Rarimo `incognito-light-registrator` @ `21e73cfc`: `internal/service/api/handlers/registerID.go`.
  https://github.com/rarimo/incognito-light-registrator/tree/21e73cfc75bd047aa7871969f8a06fc451d6f289
- Rarimo `rarime-android-app` @ `850ef28b`: `.../passportScan/nfc/NfcUseCase.kt`, `.../util/SecurityUtil.kt`.
  https://github.com/rarimo/rarime-android-app/tree/850ef28bbf9c52f1c93f6a4d0bdff2f648e5952e
- ZKPassport `circuits` @ `2e0bcec3`: `src/noir/lib/commitment/common/src/lib.nr`, `src/noir/lib/utils/src/constants.nr`,
  `src/noir/lib/sig-check/ecdsa/src/lib.nr`, `src/noir/bin/oprf-auth/src/main.nr`.
  https://github.com/zkpassport/circuits/tree/2e0bcec3a835921d137a6d5c5256f33ffc29ac14
- ZKPassport `mobile-app` @ `c52f5ef`, local copy `/home/user/dev/zkpassport-build/src/mobile-app`:
  `ios/PassportReader/Sources/PassportReader/{PassportReader,NFCPassportModel,TagReader}.swift`,
  `modules/native-passport-reader/android/.../PassportReaderModule.kt`, `src/lib/index.ts`,
  `tests/fixtures/circuit-manifest.json`.
  https://github.com/zkpassport/mobile-app/tree/c52f5ef1c4c29ce3fd7e46c6dd25d172a1f1cb0e
- Self `self` @ `8caba40b`: `packages/kmp-sdk/.../NfcBridgeHandler.kt`, `app/src/integrations/nfc/nfcScanner.ts`,
  `circuits/circuits/register/register.circom`, `specs/.../AUD-01-nfc-chip-reading-flow.md`.
  https://github.com/selfxyz/self/tree/8caba40bb6638f1a57d92d877695292be246a231
- GitHub threads: selfxyz/self#477, zkpassport/zkpassport-sdk#8, zkpassport/zkpassport-packages#180,
  rarimo/passport-contracts#62, rarimo/docs `docs/zk-passport/overview.mdx`.
- Our repository: only `BRIEF.md` exists so far, so there is no code of ours to cite.
