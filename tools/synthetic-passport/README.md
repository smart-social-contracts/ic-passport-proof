# Synthetic passports

Test documents for the circuits, the canisters and the app: a test CSCA, a document signer, the chip files of a
passport and its Active Authentication key. **Nothing here is real.** The state is `UTO` (ICAO's specimen code),
the holders are called SPECIMEN, and every key is derived from a public label, so anyone regenerates the same bytes.
Never present these documents, or a proof made from them, as a real verification.

The generator uses the Python standard library only (3.10 or newer). Hand-written DER, RSA and ECDSA keep it
deterministic and free of dependencies; the tests check the results with OpenSSL.

## Profiles

One profile per algorithm family of real documents. The last column names the states whose documents use the
family ([coverage](../../docs/phase0/coverage.md)); the documents themselves stay invented.

| Profile | CSCA → DSC certificate | DSC → SOD | Data groups | Active Authentication | Like |
|---|---|---|---|---|---|
| `rsa_aa` | RSA-4096, PKCS#1 v1.5, SHA-256 | RSA-2048, PKCS#1 v1.5, SHA-256 | SHA-256 | RSA-1024, ISO/IEC 9796-2 scheme 1, SHA-1, trailer `BC` | US, FR, GB |
| `ecdsa_noaa` | ECDSA P-384, SHA-384 | ECDSA P-256, SHA-256 | SHA-256 | none: no DG15 | |
| `ecdsa_aa` | ECDSA P-384 (explicit), SHA-256 | ECDSA P-256, SHA-256 | SHA-256 | ECDSA P-256, SHA-256 | GB |
| `rsa_sha1` | RSA-4096, PKCS#1 v1.5, SHA-1 | RSA-2048, PKCS#1 v1.5, SHA-1 | SHA-1 | none | FR, ES (older) |
| `rsa_e3` | RSA-4096, PKCS#1 v1.5, SHA-256 | RSA-2048 with e = 3, PKCS#1 v1.5, SHA-256 | SHA-256 | none | IE |
| `rsa_pss` | RSA-4096, PSS, SHA-256 | RSA-2048, PSS, SHA-256 | SHA-256 | none | CA |
| `rsa3072` | RSA-3072, PKCS#1 v1.5, SHA-256 | RSA-3072, PKCS#1 v1.5, SHA-256 | SHA-256 | none | |
| `rsa3072_pss` | RSA-3072, PSS, SHA-256 | RSA-3072, PSS, SHA-256 | SHA-256 | none | CA |
| `rsa4096` | RSA-4096, PKCS#1 v1.5, SHA-256 | RSA-4096, PKCS#1 v1.5, SHA-256 | SHA-256 | none | |
| `rsa4096_pss` | RSA-4096, PSS, SHA-256 | RSA-4096, PSS, SHA-256 | SHA-256 | none | |
| `rsa3072_e3_pss` | RSA-3072 with e = 3, PSS, SHA-256 | RSA-2048 with e = 3, PSS, SHA-256 | SHA-256 | none | KR |
| `rsa4096_e3_pss` | RSA-4096 with e = 3, PSS, SHA-256 | RSA-2048 with e = 3, PSS, SHA-256 | SHA-256 | none | CN |
| `rsa4096_e3_sha1` | RSA-4096 with e = 3, PKCS#1 v1.5, SHA-1 | RSA-2048, PKCS#1 v1.5, SHA-1 | SHA-1 | none | VA |
| `p384` | ECDSA P-256, SHA-256 | ECDSA P-384, SHA-384 | SHA-384 | none | |
| `p521` | ECDSA P-521 (explicit), SHA-512 | ECDSA P-521, SHA-512 | SHA-512 | none | ES (newest CSCA) |
| `brainpool_aa` | ECDSA brainpoolP384r1 (explicit), SHA-384 | ECDSA brainpoolP256r1 (explicit), SHA-256 | SHA-256 | ECDSA brainpoolP256r1 (explicit), SHA-256 | DE |
| `brainpool384` | ECDSA brainpoolP256r1 (explicit), SHA-256 | ECDSA brainpoolP384r1, SHA-384 | SHA-384 | none | |
| `brainpool512` | ECDSA brainpoolP512r1 (explicit), SHA-512 | ECDSA brainpoolP512r1 (explicit), SHA-512 | SHA-512 | none | BR |
| `dg_<x>_sa_<y>`, twelve of them | ECDSA P-256, SHA-256 | `<y>` = SHA-1: RSA-2048, PKCS#1 v1.5; SHA-256: ECDSA P-256; SHA-384: ECDSA P-384; SHA-512: ECDSA P-521; each with `<y>` | `<x>`, which is not `<y>` | ECDSA P-256, SHA-256 | |

All are TD3 passports with a version-0 LDS Security Object, DG1 and a DG2 placeholder without a face image (the
[photo documents](#photo-documents) below have one). One
hash serves the data groups, the signed attributes and the DSC's signature, except in the twelve `dg_<x>_sa_<y>`
profiles, one for every pair of different hashes: the LDS Security Object lists the data groups hashed with `<x>`,
and the SignerInfo digests the eContent (and the DSC signs the signed attributes) with `<y>`. Each has DG14 and DG15,
so that the hash of the data groups also hashes DG15. They are the documents of the `reg_dg_<x>_sa_<y>` circuits.
PSS uses MGF1 with the same hash and a salt as long as the digest. "Explicit" keys spell their curve out in the certificate instead of naming it, as
most real CSCAs do; OpenSSL refuses to build a chain through such a key, so the tests let it check their
signatures one by one. A chip with an ECDSA Active Authentication key also has DG14, which names the hash.

## Use

```
cd tools/synthetic-passport
python -m synthetic_passport profiles
python -m synthetic_passport generate rsa_aa /some/directory
python -m synthetic_passport aa rsa_aa 0102030405060708       # the chip's answer to INTERNAL AUTHENTICATE
python -m synthetic_passport aa ecdsa_aa 0102030405060708     # the same from an ECDSA key: r || s
```

[`documents/`](documents) holds the output for every profile. A test fails if it differs from what the generator
writes.

| File | Content |
|---|---|
| `EF.COM.bin`, `EF.SOD.bin`, `EF.DG1.bin`, `EF.DG2.bin`, `EF.DG14.bin`, `EF.DG15.bin` | The chip files, byte for byte as a reader gets them. `EF.DG15.bin` only with Active Authentication, `EF.DG14.bin` only when its key is an ECDSA key. |
| `csca.der` | The self-signed test CSCA certificate that the SOD's document signer chains to. |
| `passport.json` | `"synthetic": true`, the MRZ lines, the BAC/PACE key data (document number, date of birth, date of expiry) and the Active Authentication private key. |

**Replaying Active Authentication** without this tool: for the 8-byte challenge `RND.IFD`, pick any `M1` of
`key size − 22` bytes (106 for RSA-1024), build `F = 6A || M1 || SHA-1(M1 || RND.IFD) || BC`, and answer
`F^d mod n` in key-size bytes, with `n` and `d` from `passport.json`. The tool derives `M1` from the challenge, so
its answers are reproducible; a real chip draws a new `M1` each time. An ECDSA key answers with the plain
signature `r || s` over the hash of `RND.IFD`, made with the private key `d` of `passport.json` (the tool
derives the nonce as RFC 6979 does). A chip returns either of the two valid values of `s`, and so does the tool.

## Circuit inputs

`synthetic_passport/circuit_inputs.py` turns a document into the inputs of each circuit in
[`circuits/`](../../circuits): the trust-anchor path, the certificate and signature parts, the padded files, the
commitments and the Active Authentication signature for a request's challenge. It needs
[`ipp_crypto`](../../crypto-py) on the Python path. `circuits/scripts` uses it for the tests, the fixtures and
`prove-request`.

## Tests

```
pip install --require-hashes -r ../../crypto-py/requirements-dev.txt    # pytest only
python -m pytest
```

OpenSSL (the command line tool) must be installed. The tests let it verify each SOD up to the CSCA
(`openssl cms -verify`), read the DG15 key and open the Active Authentication signature. ECDSA signing is also
checked against the RFC 6979 test vector.

## Not covered yet

- TD1 cards, an LDS Security Object of version 1, SHA-224, curves of 224 bits, and documents whose data
  groups are hashed with another algorithm than their signed attributes.
- The chip's access protocols (BAC, PACE, secure messaging). A replay has to supply those itself from the key data
  in `passport.json`.

## Photo documents

For the app's "Show photo" (app/README.md, "My documents") the tool also makes four documents whose DG2 holds a made-up face
picture, in each format a chip uses. The picture is a cartoon drawn by [`make_faces.py`](make_faces.py) (it needs Pillow, only
to draw again), not anyone's photograph; [`faces/`](faces) holds it as `face.jpg`, `face.jp2` (JPEG 2000 in a JP2 file,
lossless, so a decoder must give back `face.png` exactly), `face.j2k` (a bare, lossy codestream) and `face-grey.jp2`.

```
python -m synthetic_passport photos
python -m synthetic_passport generate-photo rsa_aa_jp2 /some/directory
```

| Name | Profile | Picture |
|---|---|---|
| `rsa_aa_jpeg` | `rsa_aa` | `face.jpg`, JPEG |
| `rsa_aa_jp2` | `rsa_aa` | `face.jp2`, JPEG 2000 file |
| `ecdsa_noaa_j2k` | `ecdsa_noaa` | `face.j2k`, JPEG 2000 codestream |
| `ecdsa_noaa_grey` | `ecdsa_noaa` | `face-grey.jp2`, one component |

DG2 is the template 75 around one biometric information (7F61, 7F60) whose data block (5F2E) is an ISO/IEC 19794-5:2005 facial
image record with no feature points. Keys, certificates and every other file are those of the profile; only DG2 and the SOD
that lists its hash differ. The dumps are in [`documents-photo/`](documents-photo), kept apart from `documents/` because the
circuit tests and the witness vectors go through every document there and none of them looks at DG2. A test fails if they
differ from what the generator writes.
