# Phase 0: document and signature-algorithm coverage

Written 28 Nov 2026. Scope: which countries' passports (and ID cards / residence permits where known) each candidate proof stack can handle **at the signature-algorithm level**, plus the evidence behind it.
Labels used throughout: **[measured]** = computed by us from parsed certificates or code; **[claim]** = a third party's statement; **[inference]** = our reasoning from the above.

## Summary

**Certificates [measured].** Four free official master lists parsed: Germany (BSI), Netherlands (NPKD), Italy (Ministry of Interior), Sweden (Police Authority). 2,359 list entries became **713 distinct CSCA certificates** (by SHA-256 of the DER) from **138 issuers = 135 states + UN, EU, Sovereign Order of Malta**. 706 of 713 are valid on 2026-11-28; 7 are expired. 366 certificates are in all four lists, 39 in only one. All four CMS signatures verify and chain to the publisher's CSCA, whose fingerprint matches the one the publisher prints. 442 distinct valid CSCA keys (non-special issuers):

| CSCA key class (valid keys) | keys | countries |
|---|---|---|
| RSA 4096 | 264 | 89 |
| RSA 3072 | 39 | 14 |
| RSA 2048 | 2 | 2 |
| RSA 6144 | 4 | 1 (Moldova) |
| ECDSA brainpoolP384r1 | 42 | 18 |
| ECDSA P-384 | 26 | 16 |
| ECDSA P-256 | 19 | 8 |
| ECDSA P-521 | 17 | 8 |
| ECDSA brainpoolP512r1 | 15 | 8 |
| ECDSA brainpoolP256r1 | 14 | 6 |

79 states use only RSA CSCAs, 36 only EC, 20 both. **206 of 213 EC certificates (97%) carry explicit curve parameters**; all were matched to a named curve by comparing parameters (none unidentified). The CSCA certificates' own signatures: 51% RSA PKCS#1 v1.5 (mostly SHA-256), 21% RSA-PSS (mostly SHA-256 salt 32), 28% ECDSA; hashes SHA-256 490, SHA-384 88, SHA-512 84, SHA-1 51 (all certificates).

**DSC data [measured, third-party file].** The only free DSC source I could use is Self's `public_keys_parsed.json` (20,328 DSC key entries, 56 issuer countries, 53 states with a valid CSCA in our lists). It has no validity dates (expired DSCs are included) and is skewed (China alone has 7,051 entries). Entry counts: RSA-2048 17,535 (PKCS 15,642, PSS 1,893), RSA-3072 399, RSA-4096 173, RSA-1024 43, P-256 1,649, brainpoolP256r1 367, brainpoolP224r1 73, P-384 62, brainpoolP512r1 26, brainpoolP384r1 1. 825 entries use RSA exponent 3. The DSC to SOD signature hash is **not** in that file; I could not measure it.

**Algorithm-level coverage of the 135 states** (details and definitions in "Matrix"):

| | Stack 1: ZKPassport (Noir) | Stack 2: Rarimo (Circom/Noir) |
|---|---|---|
| CSCA to DSC check | in circuit; 135/135 states (100%) have every valid CSCA key supported [measured] | **not in the circuit** (EVM contracts). Rarimo's EVM contracts cover 124 states fully (91.9%), 9 partly, 2 not at all [measured]; irrelevant if we verify natively in the canister |
| DSC to SOD check, states with DSC data (53) | **53/53 (100%)** [measured] | **44/53 (83%)** fully, 7 partial, 2 no. Population-weighted 89.9% |
| All 135 states, measured + inferred | 53 yes + 82 likely = **135 (100%)**, population 100% | 44 yes + 46 likely = **90 (66.7%)**, population 86.6%; 36 unknown (26.7%, 7.8% of population); 7 partial; 2 no |
| Strict variant (Rarimo's Circom circuits only, hashes fixed per variant), 53 states with DSC data | n/a | 27 yes (50.9%), 13 maybe, 4 partial, 9 no |

Population weights are World Bank 2023 total population, not passport holders; no free issuance-weighted data exists.

**What the 100% means.** ZKPassport's circuit set contains a variant for every key class we found in the free lists and in Self's DSC list (RSA 1024 to 4096 PKCS and PSS, RSA-6144 PKCS for Moldova, ECDSA on P-192/224/256/384/521 and brainpool 192/224/256/384/512). That is an algorithm-level statement only. ZKPassport's own coverage table (their [claim]) rates passport support at 1.0 for 57 of these states and at 0.5 or higher for 98 (72.6%, population 65.9%); ID cards at 0.5 or higher for 30 states (22.2%, population 7.4%); residence permits at 0.5 or higher for 25. The gap between 100% and their ratings is not algorithms: it is untested documents, missing certificates, NFC problems, size limits (DSC cert TBS at most 1,600 bytes, signed attributes at most 256 bytes, LDS Security Object at most 700 bytes), and so on.

**Stack 2 caveat that changes the picture.** The current Rarimo SDK (`rarime-rn-sdk` 0.3.1) does **not** verify the passport signature in a circuit. Its `registerIdentity` proves only a DG1 commitment in Noir and POSTs the SOD, signed attributes, signature, DSC certificate (PEM), DG15 and the AA signature to a server (`incognito-light-registrator`), which checks the chain and signs an attestation. That path breaks R1 and R18. The in-circuit signature check exists only in the older full-verification circuits (Circom `passport-zk-circuits`; Noir `passport-zk-circuits-noir`), which Rarimo's docs describe as "not supported in the full verification mode yet" for some passports.

**Biggest practical findings.**
- Free master lists already hold essentially every *current* CSCA key that ZKPassport's registry holds: all 450 of our distinct keys are in their registry (key-material match), and of the 154 keys only they have, 151 are expired. The 4 current ones are Andorra and Turkey keys; Armenia is the only state in their registry missing from ours (expired certificates only). So the trust-anchor gap of the free lists is mainly *historical CSCAs* (needed for older passports) and 2 to 3 states, not today's keys.
- Rarimo's circuits lack P-384 (CSCA P-384 is used by 16 states; DSC P-384 appears for JP, IQ, AE), RSA-3072 PKCS with exponent 65537, RSA-4096 PSS, RSA with exponent 3 under PKCS (Ireland: 469 of 554 DSC entries), brainpoolP224r1 (older German and Emirati DSCs), and RSA-1024.
- German ID cards cannot be read by a generic reader at all: the biometric application needs Terminal Authentication (BSI TR-03127 section 3.2.1). Other EAC-protected data (fingerprints, DG3) is never needed for our claims.

**Proposed phase-2 target set** (details at the end): US, GB, FR (passport and ID card), DE (passport, brainpool), CA (RSA-PSS), BR (brainpoolP512r1), ES (passport and ID card), plus IE as a negative control for Stack 2.

---

## Method and sources

### 1. CSCA master lists [measured]

| ID | Source (retrieved 2026-11-28) | Entries | Distinct countries | List signer (CMS) | Terms |
|---|---|---|---|---|---|
| DE-BSI | https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/ElekAusweise/CSCA/GermanMasterList.zip (issued 2026-10-01; page: `.../GermanMasterList.html`) | 609 (page claims 609 certs, 119 countries) | 117 | CSCA Master List Signer 0039, ECDSA/SHA-256, brainpoolP256r1, issued by `csca-germany` | Commercial use allowed; no advertising with it; must not suggest cooperation with the BSI |
| NL-NPKD | https://www.npkd.nl/files/ml/NL_MASTERLIST.mls (signed 2026-11-09) | 428 (page claims 428) | 131 | Masterlist Signer NL, RSA-4096 PKCS#1 v1.5 SHA-256 | CC BY 4.0: name npkd.nl and retrieval date when redistributing; signed objects unaltered |
| IT-MININT | https://csca-ita.interno.gov.it/certificatiCSCA/IT_MasterListCSCA.zip (file dated 2026-09-11) | 670 | 136 | MasterListSigner 004, RSA-2048 PSS SHA-512 salt 64 | none stated |
| SE-POLISEN | http://cert.polisen.se/CSCA/SWE.ml (generated 2026-11-28) | 652 | 134 | Swedish Master List Signer, ECDSA/SHA-256, brainpoolP256r1 | none stated |

The file SHA-256 values are in `spikes/coverage/sources.json`; the files themselves are not committed. Notes:
- The NPKD download page says "by downloading you agree with our Terms of Use". The terms are CC BY 4.0 and I read them, but I did download before reading. I accepted nothing else anywhere.
- **Not fetched:** the ICAO Master List (597 certificates, issued 2026-09-24) and the ICAO PKD download. The ICAO page says the list is available "subject to the terms and conditions" and asks users to indicate agreement; the PKD download is likewise gated. I did not agree on anyone's behalf. A third-party tool pins a direct file URL for the ICAO list; I did not use it, since that would sidestep the agreement.
- Other free official sources exist for single countries (Finland, UK, Greece, Bosnia, Nigeria publish individual CSCA certificates or lists on their sites; found by search, not downloaded; Nigeria's host did not resolve).

**CMS verification, what I could and could not check.**
- Done, for all four lists: the `messageDigest` attribute equals the hash of the content; the signature over the signed attributes verifies with the embedded signer certificate; the signer certificate's signature verifies under the publisher's CSCA; the signer certificate was valid at the signing time; content type is `id-icao-cscaMasterList` (2.23.136.1.1.2).
- The publisher CSCA used as anchor was downloaded from the publisher's own site and its fingerprint equals the fingerprint printed on that site (DE SHA-256 `2084AED7...AD A8`, NL SHA-256 `411356D2...1A24`, IT SHA-1 `E8E99576...D263`, SE SHA-1 `F7FD7B82...427FDB`). The NL list's file SHA-256 equals the checksum on its page, and the SE list's SHA-1 equals the one on its page.
- Corroboration across publishers: each anchor is itself present in the other three lists.
- **Not done:** the anchor fingerprint and the list come from the same website, so this does not prove authenticity against an attacker who controls that website; an independent channel (ICAO PKD, bilateral exchange) is needed. Revocation (CRLs) of the list signers was not checked. The signer serials, validity and chain details are in `docs/phase0/coverage-ml-verification.json`; all headline numbers are in `docs/phase0/coverage-headline.json`.
- Cross-check with a different dataset [measured]: all 450 distinct key-materials (RSA modulus or EC point) of our certificates are present in ZKPassport's registry file for root `0x103662fb...876c` (614 certificates, 604 distinct keys, 139 country codes, generated 2026-11-15). The live CDN table (2026-11-19) uses a newer root with 629 certificates; I did not download that registry.

Parsing: `spikes/coverage/parse_masterlists.py` (asn1crypto, cryptography). One row per distinct certificate in `docs/phase0/coverage-csca.csv`, with the sources list. Link certificates are separate rows (same key, different certificate): 456 self-signed, 250 link or cross-signed (incl. key-type rollovers such as GB and BG, whose current P-384 CSCA key is signed by the older RSA key), 7 same-DN certificates signed by a different key type. For key statistics I count distinct keys, not certificates.

CSCA-level caveat [inference]: the CSCA certificate's own signature algorithm is only a proxy for how DSC certificates are signed. For example the GB CSCA is P-384, yet GB DSCs in Self's file are P-256 and RSA-2048.

### 2. DSC data

- **ICAO PKD**: gated (terms and agreement); not used. **ZKPassport**: their registry contains CSCA keys only; DSCs travel inside each proof. **Rarimo**: DSC keys sit in an on-chain Merkle tree I could not read without an RPC account. **Self**: publishes `common/pubkeys/public_keys_parsed.json` in `selfxyz/self` (commit `8caba40b...`, file SHA-256 `1aa3fa54...74ee`), which is what I used. The file's EC parameters are numerically damaged (truncated), so I **inferred** the curve from the bit size plus the issuing country's CSCA curve and the file's parameter classes: 256-bit class A = brainpoolP256r1 (DE, CH, AT, CN, TH), class B = P-256 (GB, NZ, HU, RW, BJ), 384-bit class used by JP/IQ/AE = P-384, the single VN entry = brainpoolP384r1, 224-bit (DE, AE) = brainpoolP224r1, 512-bit (FI, BR) = brainpoolP512r1. The 512-bit identification for Brazil matches zkpassport/circuits issue 129 (BR DSC and CSCA are brainpoolP512r1 with SHA-512). **Self's file is a third party's data; its provenance (probably ICAO PKD) and redistribution terms are unknown to me.** I only keep aggregates.
- The DSC to SOD signature **hash** is not recorded. For stack decisions I used the DSC certificate's own hash as a stand-in (for RSA-PSS entries the hash is unknown, so Rarimo's Circom-only verdict is "maybe").
- **Measured:** DSC key type, size, curve (inferred for EC), RSA exponent and the CSCA-to-DSC scheme/hash, for 53 states. **Not measured:** DSC validity, the DSC to SOD hash, SOD sizes, and anything for the other 82 states.

### 3. What each stack verifies, from code

**Stack 1: ZKPassport** (`zkpassport/circuits` @ `2e0bcec3a835921d137a6d5c5256f33ffc29ac14`, 2026-11-18; registry in `zkpassport/zkpassport-packages` @ `ed171bd8ec5a00a0f7d2e5fa5e9d8ac1dae63827`, 2026-11-27). Noir, UltraHonk.
- Split circuits: CSCA to DSC (`src/noir/bin/sig-check/dsc`, 284 variants), DSC to SOD signed attributes (`sig-check/id-data`, 282 variants), SOD to DG hash check (`data-check/integrity`, signed-attrs hash x DG hash, 5x5), then disclosure.
- Algorithm table, `src/ts/scripts/circuit-builder.ts` lines 1564 to 1680: RSA PKCS#1 v1.5 and RSA-PSS at 1024, 2048, 3072, 4096 bits; ECDSA on P-192, P-224, P-256, P-384, P-521 and brainpool 192r1, 224r1, 256r1, 384r1, 512r1 (the twisted "t1" curves are commented out; secp256k1 and brainpoolP320r1 absent); hashes SHA-1, SHA-256, SHA-384, SHA-512 (no SHA-512 with RSA-1024). Special cases: RSA-6144 PKCS with SHA-1 or SHA-256 for the CSCA key only (comment "Moldova"); P-224 with SHA-224 for DSC to SOD (comment "Lithuania"). The RSA exponent and PSS salt length are runtime inputs.
- Size limits: the signed certificate (TBS) is one of 700, 1000, 1200 or 1600 bytes; `src/noir/lib/utils/src/constants.nr`: `ECONTENT_LENGTH = 700`, `SIGNED_ATTRS_LENGTH = 256`, `DG1_LENGTH = 95`. Only DG1 is hashed inside the circuits; the DG2 hash is carried, not recomputed.
- Explicit EC parameters are handled by matching to a named curve (`zkpassport-utils/src/cms/utils.ts`, `getCurveName`).
- No DG14/DG15/Active Authentication/Chip Authentication code in the Noir circuits (grep of `src/noir` finds none).
- Their coverage table: `zkpassport-utils/src/document-coverage/snapshot.json` (generated 2026-11-15, Regula database build 323702, 227 entries) and `registry-sdk/src/document-support-rules.json` (hand-set levels 0, 0.25, 0.5, 0.75, 1). Both are **[claim]**.

**Stack 2: Rarimo.**
- Circom `rarimo/passport-zk-circuits` @ `7e2c2e618e931aa080d5fbf1dbc4ecbd9c620dde` (2026-11-05), `circuits/signatureVerifier/signatureVerification.circom`: one variant per `SIG_ALGO`, hash fixed per variant: RSA-2048 PKCS SHA-256 and SHA-1 (e = 65537), RSA-4096 PKCS SHA-256, RSA-3072 PKCS SHA-1 (e = 37187), RSA-PSS 2048 (SHA-256 with e = 3 or 65537, salt 32 or 64; SHA-384 salt 48; SHA-512 salt 64), RSA-PSS 3072 SHA-256, ECDSA P-256 (SHA-256), brainpoolP256r1 (SHA-256), brainpoolP320r1 (SHA-256), secp192r1 (SHA-1), P-224 (SHA-224), brainpoolP384r1 (SHA-384). Note: the comment block in `registerIdentityBuilder.circom` swaps the numbers 20 and 21; I followed the code. The DSC public key is proven to be in a Merkle tree (`slaveMerkleRoot`), so the **CSCA to DSC check is outside the circuit**. The DG15 (AA key) hash is included in the registration; the AA signature is checked on-chain.
- Noir `rarimo/passport-zk-circuits-noir` @ `475353c42a818d8a0e9670a46ec7cc8194a8ab7e` (2025-11-18), `noir_dl_lib/src/not_passports_zk_circuits.nr` `verify_signature`: hash is a generic parameter (SHA-1/224/256/384/512 per its README). RSA PKCS: 2048 (e = 65537 or 37187), 4096 (e = 65537), 3072 only with e = 58333, 45347 or 46271 (no plain 65537 variant); RSA-PSS: 2048 (salt 32, 48, 64; e = 3 or 65537), 3072 (salt 32). ECDSA: P-256, brainpoolP256r1, brainpoolP384r1, brainpoolP512r1, P-521, secp192r1, P-224. **No P-384 verifier is wired in.** Its README also lists RSA-PSS 4096, which the code does not contain.
- CSCA to DSC in EVM contracts: `rarimo/passport-contracts` @ `49a66b380b7e46a465f3623424b89440f63de50d`, `contracts/certificate/signers`: RSA PKCS (SHA-1/256/512), RSA-PSS (SHA-256/384/512), ECDSA P-256, brainpoolP256r1, P-384, brainpoolP384r1, brainpoolP512r1. No P-521.
- SDK `rarime-rn-sdk` @ `29b80fd3546759f72d18a98f52f8dfb880f32384` (0.3.1, 2025-12-24): `src/Rarime.ts` `registerIdentity` / `verifySodRequest`: light registration as described in the summary; server code `rarimo/incognito-light-registrator` @ `21e73cfc75bd047aa7871969f8a06fc451d6f289` (Go; I found no brainpool code in it [inference: not supported there]).

Everything above is algorithm-level. Hash and exponent compatibility of a real SOD, and whether the passport's data fits the size limits, are not tested.

### 4. Field evidence

Issues read (titles of every issue; bodies of the relevant ones):
- `zkpassport/circuits` (11 issues): **#129** (closed 2026-07-21): Brazilian passports failed because brainpoolP512r1 was not supported; the maintainer replied that Brazil "and the others you listed are all supported" and that, e.g. for Bolivia, the *certificates* are what is missing, not circuits. **#132**: Android facematch intermediate TBS limit of 500 bytes too small (633 bytes on a Samsung A15).
- `zkpassport/zkpassport-packages` (38 issues): #31 (Ireland, "Lost connection to chip"), #143 (US passport, nothing happens), #162 (Pakistani passport without a chip), **#163** ("Certificate Missing: our certificate registry does not currently support this id"), **#172** (Colombian passport: `FAILED_TO_GET_DISCLOSURE_CIRCUITS` though the registry map shows Colombia with 3 certificates), **#180** (Australian passports fail NFC; reporter suspects extended-length APDUs for long AA keys), #490 (app source out of date). No issue asks specifically about ID cards or residence permits.
- `rarimo/passport-zk-circuits` (4 issues): none about coverage.
- `selfxyz/self`: **#1962** (open, 2026-04-12): Israel and Portugal have 0 entries in `public_keys_parsed.json`, and a current Israeli biometric ID and a Portuguese Cartao de Cidadao fail in the app (both are present in our free lists, so Self's DSC/CSCA ingestion is the gap, not algorithms); **#1621** (open): German ID card fails with `6A82 file not found`; #1417 (closed): Chinese ID card; #1336 (closed): Belgian ID card MRZ validation fails; #126 (closed): "Support European ID cards".
- `privacybydesign/go-passport-issuer` **#168** (closed 2026-10-06): German ID cards cannot be read through the ICAO flow; this matches the BSI document below.

Published coverage statements **[claim]**:
- ZKPassport: homepage "130+ countries" and passports, national IDs and residence permits; docs/limitations: "Only passports, national IDs, and residence permits that comply with ICAO 9303 standards" whose issuing country publishes its signing certificates, and "some countries may have started to issue supported IDs only recently (e.g. Indian passports, EU National IDs)". The CDN table (`https://cdn.zkpassport.id/coverage/latest.json`, 2026-11-19) says 137 of 227 entries have supported chip certificates.
- Self: blog post "129 countries served through state-issued passport support" and biometric EU ID cards in "27 countries" (dated 1 Jul 2025 in the text); README: passports, biometric ID cards, Aadhaar.
- Rarimo docs ("ZK Passport" overview): "Some types of passports are not supported in the full verification mode yet due to limitations of mobile phone hardware"; "light verification ... works seamlessly with most passport types". No country list.
- A third-party registry (`zk-experiments/csca-registry` v0.5.1, unaffiliated; commit `b9e9d69f...`) says it holds 544 keys for 137 countries from DE, IT, NL, SE and ICAO lists plus Swiss/Hungarian lists via ICAO. Unverified.

### 5. PACE, BAC, EAC and LDS quirks

- **PACE vs BAC.** ICAO Doc 9303 Part 11 (Eighth Edition, consolidated text with amendment dated 23/2/26; read from `https://www.icao.int/sites/default/files/publications/DocSeries/9303_p11_cons_en.pdf`): eMRTDs issued from 1 Jan 2027 SHALL implement PACE (with or without BAC); from 1 Jan 2028 eMRTDs SHALL NOT have BAC (PACE only); all BAC eMRTDs out of circulation by 1 Jan 2038. So a PACE-only passport reader (BRIEF R5/phase 2 includes PACE) is mandatory for new documents from 2028, while most passports in circulation today still allow BAC.
- **ID cards behind EAC.** BSI TR-03127 v1.13 section 3.2.1 (read; informative translation, 2011): "Access to the biometric application of the ID card is granted solely to authenticated inspection terminals ... Access to all data groups (ID cards) and to DG3 (residence permit) is contingent upon proof of the corresponding rights via terminal authentication." So the German ID card's DG1/DG2 are not readable by us; for German residence permits only DG3 is behind TA, per the same sentence (I did not verify on a real card). Self #1621 and go-passport-issuer #168 show the practical result. I did not survey other countries' ID cards; ZKPassport's table lists chips on ID cards for 70 states and on residence permits for 40, but says nothing about EAC.
- **Other quirks seen in the evidence.** Long AA keys needing extended-length APDUs (Australia, zkpassport-packages #180); "Lost connection to chip" (Ireland, #31); US passport chip sits behind a cover shield (maintainer comment on #143); LDS 1.7 and CMS version 3 in a Brazilian SOD (circuits #129); RSA-6144 (Moldova) and P-224/SHA-224 (Lithuania) needed special circuits; RSA exponent 3 and odd exponents (Rarimo hard-codes 37187, 58333, 45347, 46271, apparently for specific countries); DSC key curve differs from CSCA curve (GB, DE, AE); key-type rollovers of CSCAs (RSA to EC in GB, BG).

---

## Matrix

### Definitions

- **Stack 1 verdict** (per country): `yes` = every valid CSCA key supported for CSCA to DSC *and* every DSC class observed in Self's list supported for DSC to SOD; `likely` = every valid CSCA key supported and no DSC data (DSC assumed to be an ordinary RSA/EC key; ZKPassport covers all of them); `partial` / `no` otherwise; `unknown` = no DSC data and CSCA not supported.
- **Stack 2 verdict** = DSC to SOD in Rarimo's circuits (Circom or Noir; CSCA to DSC is outside the circuit): `yes` = all observed DSC classes supported; `partial` = some; `no` = none; `likely` = no DSC data, and the CSCA key class (as proxy) is supported; `unknown` = no DSC data and the proxy is not supported (the DSC key may well differ).
- `basis` says whether the verdict used DSC data. Columns "P / ID / RP chip" come from ZKPassport's own table (Regula-derived, [claim]): whether the series in circulation carry a chip (`none` = documents exist, no chip; `-` = no such document listed). "ZKP claim" is their hand-set support level (0 to 1) for passport / ID card / residence permit.
- The ID card and residence permit verdicts equal the passport verdict, because the free lists do not say which CSCA signs which document type; Italy, for example, runs separate document signers per type. Treat the ID card columns as "chip present, algorithm family as the country's CSCA", not as tested.

### Headline

| Measure (135 states) | Stack 1 | Stack 2 |
|---|---|---|
| yes (measured, CSCA and DSC) | 53 (39.3%; pop 54.9%) | 44 (32.6%; pop 49.4%) |
| likely (CSCA proxy, no DSC data) | 82 (60.7%; pop 45.1%) | 46 (34.1%; pop 37.2%) |
| partial | 0 | 7 (5.2%; pop 4.5%): AE, AT, DE, FI, IE, IR, JP |
| no | 0 | 2 (1.5%): IQ, NP |
| unknown | 0 | 36 (26.7%; pop 7.8%) |
| yes or likely | **135 (100%)** | **90 (66.7%; pop 86.6%)** |

ZKPassport's own claims for the same 135 states: chip certificates supported 133 (98.5%); passport level at least 0.5: 98 (72.6%); ID card at least 0.5: 30 (22.2%).

Population is missing for TW and VA; the percentages use the 133 states with population.

### Per-country table

Generated by `spikes/coverage/render_table.py` from `docs/phase0/coverage-matrix.csv`, which has the full DSC classes and more columns. Short forms: `bp256` = brainpoolP256r1; `RSA2048/pkcs-sha256 x16` = 16 DSC entries; `/e3` = RSA exponent 3.

| Country | P / ID / RP chip (ZKP table) | CSCA keys valid on 2026-11-28 | DSC key classes (Self list, entries) | ZKP claim P / ID / RP | Stack 1 | Stack 2 | basis |
|---|---|---|---|---|---|---|---|
| AD Andorra | chip/-/none | RSA4096 | - | 1/0/0 | likely | likely | csca-only |
| AE United Arab Emirates | chip/none/- | bp256; P-384 | bp256/sha256 x50; bp224/sha256 x42; P-384/sha256 x1 | 0.75/0/0 | yes | partial | csca+dsc |
| AG Antigua and Barbuda | chip/none/- | RSA4096 | - | 0.75/0/0 | likely | unknown | csca-only |
| AL Albania | chip/chip/chip | RSA4096 | - | 0.75/0/0 | likely | likely | csca-only |
| AO Angola | chip/none/none | bp384 | - | ?/?/? | likely | likely | csca-only |
| AR Argentina | chip/chip/- | RSA3072; RSA4096 | RSA2048/pkcs-sha256 x16 | 1/0/0 | yes | yes | csca+dsc |
| AT Austria | chip/chip/chip | bp384 | bp256/sha384 x48; RSA3072/pkcs-sha256 x1; RSA2048/pkcs-sha256 x1 … | 1/0.5/0 | yes | partial | csca+dsc |
| AU Australia | chip/none/- | RSA4096 | RSA2048/pkcs-sha256 x727; RSA2048/pkcs-sha1 x68 | 1/0/0 | yes | yes | csca+dsc |
| AZ Azerbaijan | chip/chip/none | RSA4096 | - | 0.75/0/0 | likely | likely | csca-only |
| BA Bosnia and Herzegovina | chip/chip/none | bp256 | - | 1/0/0 | likely | likely | csca-only |
| BB Barbados | chip/chip/- | RSA4096 | - | 0.75/0/0 | likely | likely | csca-only |
| BD Bangladesh | chip/none/- | bp384 | - | ?/?/? | likely | likely | csca-only |
| BE Belgium | chip/chip/chip | P-256; RSA4096 | - | 1/0.5/0.5 | likely | likely | csca-only |
| BG Bulgaria | chip/chip/chip | P-384; RSA4096 | RSA4096/pkcs-sha256 x90 | 1/0.5/0 | yes | yes | csca+dsc |
| BH Bahrain | chip/chip/none | RSA4096 | RSA2048/pss-? x5 | 0.25/0/0 | yes | yes | csca+dsc |
| BJ Benin | chip/chip/- | P-256 | P-256/sha256 x1 | 0.5/0/0 | yes | yes | csca+dsc |
| BM Bermuda | chip/none/- | P-384 | - | 0.25/0/0 | likely | unknown | csca-only |
| BR Brazil | chip/none/- | bp512 | bp512/sha512 x2 | 1/0/0 | yes | yes | csca+dsc |
| BS Bahamas | chip/none/none | RSA4096 | - | 0.25/0/0 | likely | unknown | csca-only |
| BW Botswana | chip/none/none | RSA4096 | - | 0.5/0/0 | likely | likely | csca-only |
| BY Belarus | chip/chip/chip | P-384 | - | 0.5/0.25/0 | likely | unknown | csca-only |
| BZ Belize | chip/none/none | RSA4096 | RSA3072/pss-? x14 | 0.25/0/0 | yes | yes | csca+dsc |
| CA Canada | chip/none/none | RSA4096 | RSA2048/pss-? x622; RSA3072/pss-? x133 | 1/0/0 | yes | yes | csca+dsc |
| CH Switzerland | chip/chip/chip | bp384; bp512 | bp256/sha384 x195; bp256/sha512 x5 | 1/0/0.5 | yes | yes | csca+dsc |
| CI Cote d'Ivoire | chip/chip/chip | RSA4096 | - | 0.5/0/0 | likely | likely | csca-only |
| CL Chile | chip/chip/- | RSA3072; RSA4096 | - | 1/0/0 | likely | unknown | csca-only |
| CM Cameroon | chip/chip/none | P-384; RSA4096 | RSA4096/pkcs-sha512 x1 | 0.5/0/0 | yes | yes | csca+dsc |
| CN China | chip/chip/none | bp384; RSA4096 | RSA2048/pkcs-sha256 x6961; RSA2048/pkcs-sha1 x90; RSA2048/e3/pss-? x86 | 1/0/0 | yes | yes | csca+dsc |
| CO Colombia | chip/none/none | RSA3072; RSA4096 | RSA2048/pkcs-sha256 x2 | 1/0/0 | yes | yes | csca+dsc |
| CR Costa Rica | chip/none/- | bp384 | - | 0.5/0/0 | likely | likely | csca-only |
| CY Cyprus | chip/chip/chip | bp256; bp384 | - | 1/0.5/0.5 | likely | likely | csca-only |
| CZ Czech Republic | chip/chip/chip | RSA3072 | RSA2048/pss-? x152 | 1/0.5/0.5 | yes | yes | csca+dsc |
| DE Germany | chip/chip/chip | bp384; bp512 | bp256/sha384 x31; bp224/sha1 x19; bp224/sha256 x12 | 1/0.5/0.5 | yes | partial | csca+dsc |
| DK Denmark | chip/-/chip | RSA3072 | - | 1/0/0.5 | likely | unknown | csca-only |
| DM Dominica | chip/none/- | RSA4096 | - | 0.25/0/0 | likely | unknown | csca-only |
| DO Dominican Republic | chip/chip/none | P-384 | - | ?/?/? | likely | unknown | csca-only |
| DZ Algeria | chip/chip/- | P-384 | - | 0.75/0/0 | likely | unknown | csca-only |
| EC Ecuador | chip/chip/- | RSA4096 | - | 0.75/0/0 | likely | unknown | csca-only |
| EE Estonia | chip/chip/chip | RSA4096 | - | 1/0.5/0.5 | likely | unknown | csca-only |
| EG Egypt | none/none/- | P-384; P-521 | - | ?/?/? | likely | unknown | csca-only |
| ES Spain | chip/chip/chip | P-521; RSA4096 | RSA2048/pkcs-sha1 x84; RSA2048/pkcs-sha256 x83 | 1/0.5/0.5 | yes | yes | csca+dsc |
| ET Ethiopia | chip/chip/- | bp512 | - | 0.25/0/0 | likely | likely | csca-only |
| FI Finland | chip/chip/chip | bp512; RSA4096 | RSA2048/pkcs-sha256 x36; bp512/sha512 x24; RSA3072/pkcs-sha256 x8 | 1/0.5/0.5 | yes | partial | csca+dsc |
| FR France | chip/chip/chip | RSA4096 | RSA2048/pkcs-sha256 x2016; RSA2048/pkcs-sha1 x32 | 1/0.5/0.5 | yes | yes | csca+dsc |
| GB United Kingdom | chip/none/chip | P-384; RSA4096 | RSA2048/pkcs-sha256 x2454; P-256/sha256 x1572 | 1/0/0 | yes | yes | csca+dsc |
| GE Georgia | chip/chip/- | RSA4096 | - | 1/0/0 | likely | likely | csca-only |
| GH Ghana | chip/chip/none | RSA4096 | - | 0.5/0.25/0 | likely | unknown | csca-only |
| GM Gambia | chip/chip/chip | RSA4096 | - | 0.75/0/0 | likely | unknown | csca-only |
| GR Greece | chip/chip/chip | RSA4096 | - | 1/0.5/0.5 | likely | likely | csca-only |
| HR Croatia | chip/chip/chip | RSA4096 | - | 1/0.5/0.5 | likely | unknown | csca-only |
| HU Hungary | chip/chip/chip | P-384; P-521; RSA4096 | RSA2048/pkcs-sha1 x68; P-256/sha256 x19; RSA2048/pkcs-sha256 x12 | 1/0.5/0.5 | yes | yes | csca+dsc |
| ID Indonesia | chip/none/none | P-256; RSA4096 | RSA2048/pkcs-sha256 x14 | 0.5/0/0 | yes | yes | csca+dsc |
| IE Ireland | chip/chip/chip | RSA4096 | RSA2048/e3/pkcs-sha256 x469; RSA2048/pkcs-sha256 x85 | 1/0.5/0.5 | yes | partial | csca+dsc |
| IL Israel | chip/chip/none | P-384; RSA4096 | - | 0.75/0/0 | likely | unknown | csca-only |
| IN India | chip/none/none | P-256; RSA4096 | - | 0.25/0/0 | likely | likely | csca-only |
| IQ Iraq | chip/chip/none | P-521 | P-384/sha512 x5 | 0.25/0/0 | yes | no | csca+dsc |
| IR Iran, Islamic Republic | chip/none/none | RSA4096 | RSA3072/pkcs-sha256 x1; RSA3072/pkcs-sha256 x1; RSA3072/pkcs-sha256 x1 … | 0.75/0/0 | yes | partial | csca+dsc |
| IS Iceland | chip/chip/chip | P-521; RSA2048; RSA4096 | RSA4096/pkcs-sha256 x38; RSA2048/pkcs-sha256 x36 | 1/0.5/0 | yes | yes | csca+dsc |
| IT Italy | chip/chip/chip | RSA4096 | RSA2048/pss-? x36; RSA2048/pkcs-sha1 x21 | 1/0.5/0.5 | yes | yes | csca+dsc |
| JM Jamaica | chip/chip/- | RSA4096 | - | 0.25/0/0 | likely | likely | csca-only |
| JO Jordan | chip/none/none | bp384 | - | 0.25/0/0 | likely | likely | csca-only |
| JP Japan | chip/none/- | P-384; RSA4096 | RSA2048/e3/pss-? x76; P-384/sha384 x56; RSA2048/pss-? x51 | 1/0/0 | yes | partial | csca+dsc |
| KE Kenya | chip/chip/- | RSA4096 | - | 0.75/0/0 | likely | likely | csca-only |
| KG Kyrgyzstan | chip/chip/- | P-256 | - | ?/?/? | likely | likely | csca-only |
| KN Saint Kitts and Nevis | chip/none/- | RSA4096 | - | 0.25/0/0 | likely | unknown | csca-only |
| KP Korea, Democratic Peop | none/-/none | RSA4096 | - | 0.25/0/0 | likely | likely | csca-only |
| KR Korea, Republic of | chip/none/none | RSA3072 | RSA2048/e3/pss-? x194 | 1/0/0 | yes | yes | csca+dsc |
| KS Kosovo | ?/?/? | RSA4096 | - | ?/?/? | likely | likely | csca-only |
| KW Kuwait | chip/none/none | RSA4096 | - | 0.75/0/0 | likely | likely | csca-only |
| KZ Kazakhstan | chip/chip/chip | RSA4096 | - | 0.5/0.25/0 | likely | likely | csca-only |
| LB Lebanon | chip/none/none | bp384 | - | 0.5/0/0 | likely | likely | csca-only |
| LI Liechtenstein | chip/chip/chip | RSA4096 | - | 1/0/0 | likely | likely | csca-only |
| LT Lithuania | chip/chip/chip | bp256; P-521 | - | 0.5/0.5/0.5 | likely | likely | csca-only |
| LU Luxembourg | chip/chip/chip | RSA4096 | RSA2048/pss-? x109; RSA2048/pkcs-sha1 x2 | 1/0.5/0.5 | yes | yes | csca+dsc |
| LV Latvia | chip/chip/chip | bp256; bp384 | - | 1/0.5/0.5 | likely | likely | csca-only |
| MA Morocco | chip/none/none | RSA4096 | RSA2048/pkcs-sha256 x3 | 0.75/0/0 | yes | yes | csca+dsc |
| MC Monaco | chip/chip/chip | RSA4096 | - | 1/0.5/0 | likely | likely | csca-only |
| MD Moldova, Republic of | chip/chip/none | RSA6144 | RSA2048/pkcs-sha256 x67 | 0/0/0 | yes | yes | csca+dsc |
| ME Montenegro | chip/chip/none | RSA4096 | - | 0.75/0/0 | likely | unknown | csca-only |
| MK North Macedonia, Repub | chip/none/none | RSA3072; RSA4096 | - | 0.75/0/0 | likely | unknown | csca-only |
| MN Mongolia | chip/none/none | RSA4096 | RSA2048/pss-? x5 | 0.25/0/0 | yes | yes | csca+dsc |
| MT Malta | chip/chip/chip | RSA4096 | - | ?/?/? | likely | unknown | csca-only |
| MV Maldives | chip/none/- | RSA4096 | - | ?/?/? | likely | likely | csca-only |
| MX Mexico | chip/none/- | RSA4096 | RSA2048/pkcs-sha512 x12 | 0.5/0/0 | yes | yes | csca+dsc |
| MY Malaysia | chip/none/- | RSA3072 | RSA2048/pss-? x189 | 1/0/0 | yes | yes | csca+dsc |
| MZ Mozambique | chip/none/none | P-384 | - | ?/?/? | likely | unknown | csca-only |
| NA Namibia | chip/none/- | P-384; RSA4096 | - | ?/?/? | likely | unknown | csca-only |
| NG Nigeria | chip/chip/none | bp512; RSA4096 | RSA2048/pkcs-sha256 x1 | 0.75/0/0 | yes | yes | csca+dsc |
| NL Netherlands | chip/chip/chip | RSA3072; RSA4096 | - | 1/0.5/0.5 | likely | unknown | csca-only |
| NO Norway | chip/chip/chip | RSA4096 | RSA2048/pkcs-sha256 x1 | 1/0.5/0.5 | yes | yes | csca+dsc |
| NP Nepal | chip/none/- | RSA4096 | RSA3072/pkcs-sha256 x104 | 0.25/0/0 | yes | no | csca+dsc |
| NZ New Zealand | chip/none/- | P-384; RSA4096 | RSA2048/pkcs-sha256 x182; P-256/sha256 x52 | 1/0/0 | yes | yes | csca+dsc |
| OM Oman | chip/none/- | bp256 | - | 1/0/0 | likely | likely | csca-only |
| PA Panama | chip/none/none | RSA4096 | RSA2048/pkcs-sha256 x43 | 0.75/0/0 | yes | yes | csca+dsc |
| PE Peru | chip/chip/none | bp384 | - | 0.5/0/0 | likely | likely | csca-only |
| PH Philippines | chip/none/none | RSA4096 | - | 1/0/0 | likely | unknown | csca-only |
| PK Pakistan | chip/none/- | bp384 | - | 0.25/0/0 | likely | likely | csca-only |
| PL Poland | chip/chip/chip | RSA3072 | - | 1/0.25/0.25 | likely | unknown | csca-only |
| PS Palestine, State of | chip/none/- | bp384 | - | 0.25/0/0 | likely | likely | csca-only |
| PT Portugal | chip/chip/chip | RSA4096 | - | 1/0.5/0.5 | likely | likely | csca-only |
| PY Paraguay | chip/chip/none | RSA4096 | - | 1/0.5/0.5 | likely | unknown | csca-only |
| QA Qatar | chip/none/none | RSA4096 | RSA2048/pkcs-sha256 x3 | 0.5/0/0 | yes | yes | csca+dsc |
| RO Romania | chip/chip/chip | RSA4096 | RSA2048/pkcs-sha256 x8 | 1/0.5/0.5 | yes | yes | csca+dsc |
| RS Serbia | chip/none/none | RSA3072 | - | 0.75/0/0 | likely | likely | csca-only |
| RU Russian Federation | chip/none/none | P-256 | - | 0.75/0/0 | likely | likely | csca-only |
| RW Rwanda | chip/none/- | P-256 | P-256/sha256 x5 | 0.5/0/0 | yes | yes | csca+dsc |
| SA Saudi Arabia | chip/none/none | P-256 | - | 0.5/0/0 | likely | likely | csca-only |
| SC Seychelles | chip/none/- | P-384 | - | 0.25/0/0 | likely | unknown | csca-only |
| SD Sudan | chip/none/none | bp384 | - | ?/?/? | likely | likely | csca-only |
| SE Sweden | chip/chip/chip | bp512; RSA4096 | RSA2048/pss-? x187; RSA3072/pss-? x109 | 1/0.5/0.5 | yes | yes | csca+dsc |
| SG Singapore | chip/none/- | RSA4096 | RSA2048/pkcs-sha256 x45; RSA2048/pss-? x24 | 1/0/0 | yes | yes | csca+dsc |
| SI Slovenia | chip/chip/chip | RSA4096 | - | 1/0.5/0.5 | likely | unknown | csca-only |
| SK Slovakia | chip/chip/chip | RSA4096 | RSA2048/pkcs-sha256 x42 | ?/?/? | yes | yes | csca+dsc |
| SL Sierra Leone | chip/chip/none | RSA4096 | - | 0.25/0/0 | likely | likely | csca-only |
| SM San Marino | chip/chip/- | RSA2048; RSA4096 | - | 1/0/0 | likely | unknown | csca-only |
| SN Senegal | chip/chip/- | RSA4096 | - | 0.25/0/0 | likely | unknown | csca-only |
| SY Syrian Arab Republic | chip/none/none | RSA4096 | - | 0.25/0/0 | likely | likely | csca-only |
| TG Togo | chip/none/none | RSA4096 | - | ?/?/? | likely | unknown | csca-only |
| TH Thailand | chip/none/- | bp384; RSA4096 | RSA2048/pkcs-sha256 x78; bp256/sha256 x15 | 1/0/0 | yes | yes | csca+dsc |
| TJ Tajikistan | chip/none/none | RSA3072 | - | 0.75/0/0 | likely | unknown | csca-only |
| TL Timor-Leste | chip/none/none | RSA3072 | - | 0.25/0/0 | likely | unknown | csca-only |
| TM Turkmenistan | chip/-/none | RSA4096 | RSA2048/pkcs-sha256 x356 | 0.75/0/0 | yes | yes | csca+dsc |
| TR Turkey | chip/chip/none | P-521; RSA4096 | - | 1/0.5/0 | likely | likely | csca-only |
| TW Taiwan, Province of Ch | chip/none/chip | RSA4096 | - | 1/0/0 | likely | likely | csca-only |
| TZ Tanzania, United Repub | chip/none/none | RSA4096 | RSA2048/pss-? x89 | 0.5/0/0 | yes | yes | csca+dsc |
| UA Ukraine | chip/chip/chip | RSA4096 | RSA4096/pkcs-sha256 x44 | 1/0.5/0 | yes | yes | csca+dsc |
| UG Uganda | chip/none/- | RSA4096 | - | 0.5/0/0 | likely | likely | csca-only |
| US United States | chip/none/- | RSA4096 | RSA2048/pkcs-sha256 x1458 | 1/0/0 | yes | yes | csca+dsc |
| UY Uruguay | chip/chip/- | bp384 | - | 1/0.5/0 | likely | likely | csca-only |
| UZ Uzbekistan | chip/chip/none | bp384; RSA4096 | RSA2048/pkcs-sha256 x10 | 0.75/0/0 | yes | yes | csca+dsc |
| VA Holy See (Vatican City | chip/-/- | RSA4096 | - | 1/0/0 | likely | unknown | csca-only |
| VC Saint Vincent and the  | chip/none/- | RSA4096 | - | 0.5/0/0 | likely | unknown | csca-only |
| VN Viet Nam | chip/chip/- | bp512 | bp384/sha384 x1 | 1/0/0 | yes | yes | csca+dsc |
| YE Yemen | none/chip/- | RSA3072 | - | 0.25/0/0 | likely | unknown | csca-only |
| ZW Zimbabwe | chip/none/- | P-521 | - | 0.25/0/0 | likely | likely | csca-only |
| ZZ  | ?/?/? | none valid | RSA1024/pkcs-sha256 x43 | ?/?/? | unknown | unknown | csca+dsc |

UN, EU and Sovereign Order of Malta (XO) appear in `coverage-csca.csv` and are excluded from the percentages.

---

## Proposed phase-2 target set

Goals: cover each algorithm family on the Stack-1 path, include one case where Stack 2 differs, include ID cards, and pick countries whose CSCAs are in all four free lists (true for all below).

| # | Country | Why | Algorithms [measured] |
|---|---|---|---|
| 1 | **United States** | Baseline and largest rich-world population; simplest path | CSCA RSA-4096 PKCS SHA-256; DSC RSA-2048 PKCS SHA-256 (1,458 entries). Stack 1 and 2 yes. Passport only (no chip ID card) |
| 2 | **United Kingdom** | ECDSA NIST plus RSA in one country; shows CSCA/DSC curve mismatch | CSCA P-384 (RSA-4096 link); DSC RSA-2048 PKCS and P-256. Both yes |
| 3 | **France** | Passport and chip ID card (CNIE); EU ID-card path | CSCA RSA-4096; DSC RSA-2048 PKCS SHA-256/SHA-1. Both yes. ZKP claims ID 0.5 |
| 4 | **Germany** | Brainpool family, the hardest for Stack 2; passport only | CSCA bp384/bp512; DSC bp256 and legacy bp224 (Stack 2 partial: no bp224). **ID card unreadable (TA)** |
| 5 | **Canada** | RSA-PSS everywhere, the PSS code path | CSCA RSA-4096 PSS SHA-256; DSC RSA-2048 and 3072, PSS (hash not recorded). Both yes ("maybe" in strict Circom) |
| 6 | **Brazil** | brainpoolP512r1 end to end; 211M people; known earlier failure | CSCA and DSC bp512 ECDSA SHA-512. Stack 1 yes; Stack 2 yes only via the Noir variant |
| 7 | **Spain** | Chip ID card (DNIe), RSA/EC mixed CSCA | CSCA P-521 and RSA-4096; DSC RSA-2048 PKCS SHA-1/SHA-256. Both yes |
| 8 | **Ireland** (negative control) | RSA exponent 3 and "lost connection to chip" report; Stack 2 partial | DSC RSA-2048 PKCS e = 3 (469 of 554 entries). Stack 1 yes, Stack 2 partial |

Candidates deferred: Japan (RSA-PSS e = 3, P-384; no chip ID card, Stack 2 partial), Sweden (brainpoolP512r1 CSCA, PSS DSCs, chip ID card), Italy (separate document signers per document type), India (largest population, CSCA P-256 or RSA-4096, but no DSC data and ZKPassport rates it 0.25), Moldova (RSA-6144, a code special case that ZKPassport's own table still marks unsupported).
The maintainer should say which nationalities of real documents he can test; with the list above, the first real-passport test is best done with the one that matches a document in hand. Phase 2 should also record, per tested document, the DSC to SOD hash, SOD size, LDS version and PACE/BAC/AA/CA support, to build the data this phase could not get.

## What I could not get, and why

- **DSC to SOD hash and validity, for any country**, and DSC data for 82 states: no free source (ICAO PKD gated; Self's list lacks both).
- **The ICAO Master List and PKD**: behind an agreement the maintainer must decide on.
- **Other national master lists**: found none beyond the four (plus single-certificate pages not downloaded).
- **LDS version, PACE/BAC/AA/CA distribution per country**, ID card CSCA/DSC separation: no free dataset.
- **Rarimo's production behaviour**: the server is gone; only code was read. Rarimo's on-chain DSC tree was not read.
- **Real-document tests**: none were run.
- **Independent trust in the anchors**: the fingerprints come from the same websites as the lists.

## Reproduction

`spikes/coverage/fetch.sh` (downloads), `run.sh` (parse and build, inside `sandbox.sh`), `requirements.txt` (pinned), `sources.json` (URLs, retrieved SHA-256, published fingerprints), `stack_support.py` (the two support tables with file references), `render_table.py`. The scratch directory was `/home/user/dev/ic-passport-proof-build/coverage`; it exceeded the 0.5 GB budget because of shallow clones of the Rarimo repositories (about 460 MB). I could not delete parts of one clone (a safety check refused the glob removal), so those directories remain for the lead to delete.
