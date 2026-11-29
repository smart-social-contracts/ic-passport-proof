# Synthetic passports

Test documents for the circuits, the canisters and the app: a test CSCA, a document signer, the chip files of a
passport and its Active Authentication key. **Nothing here is real.** The state is `UTO` (ICAO's specimen code),
the holders are called SPECIMEN, and every key is derived from a public label, so anyone regenerates the same bytes.
Never present these documents, or a proof made from them, as a real verification.

The generator uses the Python standard library only (3.10 or newer). Hand-written DER, RSA and ECDSA keep it
deterministic and free of dependencies; the tests check the results with OpenSSL.

## Profiles

| Profile | CSCA → DSC certificate | DSC → SOD | Data groups | Active Authentication |
|---|---|---|---|---|
| `rsa_aa` | RSA-4096, PKCS#1 v1.5, SHA-256 | RSA-2048, PKCS#1 v1.5, SHA-256 | DG1, DG2, DG15 (SHA-256) | RSA-1024, ISO/IEC 9796-2 scheme 1, SHA-1, trailer `BC` |
| `ecdsa_noaa` | ECDSA P-384, SHA-384 | ECDSA P-256, SHA-256 | DG1, DG2 (SHA-256) | none: no DG15 |

Both are TD3 passports with a version-0 LDS Security Object. DG2 is a placeholder without a face image.

## Use

```
cd tools/synthetic-passport
python -m synthetic_passport profiles
python -m synthetic_passport generate rsa_aa /some/directory
python -m synthetic_passport aa rsa_aa 0102030405060708       # the chip's answer to INTERNAL AUTHENTICATE
```

[`documents/`](documents) holds the output for every profile. A test fails if it differs from what the generator
writes.

| File | Content |
|---|---|
| `EF.COM.bin`, `EF.SOD.bin`, `EF.DG1.bin`, `EF.DG2.bin`, `EF.DG15.bin` | The chip files, byte for byte as a reader gets them. `EF.DG15.bin` only with Active Authentication. |
| `csca.der` | The self-signed test CSCA certificate that the SOD's document signer chains to. |
| `passport.json` | `"synthetic": true`, the MRZ lines, the BAC/PACE key data (document number, date of birth, date of expiry) and the Active Authentication private key. |

**Replaying Active Authentication** without this tool: for the 8-byte challenge `RND.IFD`, pick any `M1` of
`key size − 22` bytes (106 for RSA-1024), build `F = 6A || M1 || SHA-1(M1 || RND.IFD) || BC`, and answer
`F^d mod n` in key-size bytes, with `n` and `d` from `passport.json`. The tool derives `M1` from the challenge, so
its answers are reproducible; a real chip draws a new `M1` each time.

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

- ECDSA Active Authentication (needs DG14 with `ActiveAuthenticationInfo`), other hash algorithms, RSA-PSS,
  explicit curve parameters, TD1 cards.
- The chip's access protocols (BAC, PACE, secure messaging). A replay has to supply those itself from the key data
  in `passport.json`.
