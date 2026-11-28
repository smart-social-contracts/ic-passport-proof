"""What each candidate proof stack can verify, as read from its code (algorithm level only).

Everything here is transcribed by hand from the files named in the comments, at the commits named in coverage.md.
It says nothing about whether a real passport works end to end (size limits, parsing quirks, NFC, AA/CA are separate).

Naming of inputs (as produced by parse_masterlists.py / build_matrix.py):
  key_type  'RSA' | 'EC'
  param     RSA: modulus bits as a string; EC: curve label, e.g. 'secp256r1 (P-256)', 'brainpoolP384r1'
  scheme    'pkcs' (RSASSA-PKCS1-v1_5) | 'pss' (RSASSA-PSS) | 'ecdsa'
  hash      'sha1' | 'sha224' | 'sha256' | 'sha384' | 'sha512' | '?' (unknown)
"""

# ------------------------------------------------------------------------------------------------ Stack 1: ZKPassport
# zkpassport/circuits @ 2e0bcec3a835921d137a6d5c5256f33ffc29ac14, src/ts/scripts/circuit-builder.ts
#   SIGNATURE_ALGORITHMS_SUPPORTED (l.1564-1590), HASH_ALGORITHMS_SUPPORTED = sha1/sha256/sha384/sha512,
#   generateDscCircuits (CSCA -> DSC): RSA 1024/2048/3072/4096 PKCS and PSS (no sha512 at 1024) + special case RSA-6144 PKCS with sha1/sha256 only,
#   generateIdDataCircuits (DSC -> SOD signed attributes): same table, plus the special case P-224 with SHA-224; no RSA-6144.
S1_CURVES = {
    "secp192r1", "secp224r1 (P-224)", "secp256r1 (P-256)", "secp384r1 (P-384)", "secp521r1 (P-521)",
    "brainpoolP192r1", "brainpoolP224r1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1",
}  # brainpool "t1" curves are commented out in the builder; secp256k1 and brainpoolP320r1 are absent
S1_HASHES = {"sha1", "sha256", "sha384", "sha512", "?"}


def s1_supported(key_type, param, scheme, hash_, role, exponent=None):
    """role: 'csca' (CSCA key verifies the DSC cert) or 'dsc' (DSC key verifies the SOD signed attributes)."""
    if key_type == "RSA":
        bits = int(param)
        if hash_ not in S1_HASHES:
            return False
        if bits in (2048, 3072, 4096):
            return True
        if bits == 1024:
            return hash_ != "sha512"
        if bits == 6144:
            return role == "csca" and scheme == "pkcs" and hash_ in ("sha1", "sha256", "?")
        return False
    if key_type == "EC":
        if param not in S1_CURVES:
            return False
        if hash_ == "sha224":
            return role == "dsc" and param == "secp224r1 (P-224)"
        return hash_ in S1_HASHES
    return False


# ------------------------------------------------------------------------------------------------ Stack 2: Rarimo
# (a) rarimo/passport-zk-circuits (Circom) @ 7e2c2e618e931aa080d5fbf1dbc4ecbd9c620dde,
#     circuits/signatureVerifier/signatureVerification.circom: SIG_ALGO 1-4, 10-15, 20-25. The CSC (DSC) key signs the SOD signed attributes.
#     Hash is fixed per SIG_ALGO. Key sizes are CHUNK_SIZE*CHUNK_NUMBER (32 -> 2048, 48 -> 3072, 64 -> 4096; EC: 4 -> 256, 5 -> 320, 3 -> 192, 7x32 -> 224, 6 -> 384).
CIRCOM = {
    # (kind, bits/curve, exponent, scheme): hashes
    ("RSA", "2048", "65537", "pkcs"): {"sha256", "sha1"},      # SIG_ALGO 1, 3
    ("RSA", "4096", "65537", "pkcs"): {"sha256"},               # 2
    ("RSA", "3072", "37187", "pkcs"): {"sha1"},                 # 4 (odd exponent, one country's key)
    ("RSA", "2048", "3", "pss"): {"sha256"},                    # 10
    ("RSA", "2048", "65537", "pss"): {"sha256", "sha384", "sha512"},  # 11, 12, 13, 15
    ("RSA", "3072", "65537", "pss"): {"sha256"},                # 14
    ("EC", "secp256r1 (P-256)", "", "ecdsa"): {"sha256"},       # 20
    ("EC", "brainpoolP256r1", "", "ecdsa"): {"sha256"},         # 21
    ("EC", "brainpoolP320r1", "", "ecdsa"): {"sha256"},         # 22
    ("EC", "secp192r1", "", "ecdsa"): {"sha1"},                 # 23
    ("EC", "secp224r1 (P-224)", "", "ecdsa"): {"sha224"},       # 24
    ("EC", "brainpoolP384r1", "", "ecdsa"): {"sha384"},         # 25
}
# (b) rarimo/passport-zk-circuits-noir @ 475353c42a818d8a0e9670a46ec7cc8194a8ab7e, noir_dl_lib/src/not_passports_zk_circuits.nr verify_signature
#     SIG_TYPE 1-8 RSA PKCS, 10-15 RSA-PSS, 20-27 ECDSA. The hash is a generic parameter (SHA-1/224/256/384/512 per README).
NOIR_RSA = {
    ("2048", "pkcs"): {"65537", "37187"},                        # types 1,3,5 and 4
    ("4096", "pkcs"): {"65537"},                                 # type 2
    ("3072", "pkcs"): {"58333", "45347", "46271"},               # types 6,7,8 (no plain 65537 variant in the code)
    ("2048", "pss"): {"3", "65537"},                             # types 10-13, 15
    ("3072", "pss"): {"65537"},                                  # type 14
}
NOIR_CURVES = {"secp256r1 (P-256)", "brainpoolP256r1", "secp192r1", "secp224r1 (P-224)", "brainpoolP384r1",
               "brainpoolP512r1", "secp521r1 (P-521)"}  # no secp384r1 verifier is wired in (curves/secp384r1.nr is bignum support only)


def _curve_norm(p):
    return {"secp224r1": "secp224r1 (P-224)", "secp224r1 (P-224)": "secp224r1 (P-224)"}.get(p, p)


def s2_dsc_supported(key_type, param, exponent, scheme, hash_):
    """DSC -> SOD in-circuit support in Rarimo's circuits (Circom or Noir). Returns 'yes' | 'maybe' | 'no'.
    'maybe' = only a Circom variant with a fixed hash fits and our hash is unknown; assumes the SOD hash equals the DSC cert's hash otherwise."""
    param = _curve_norm(param)
    if key_type == "RSA":
        e = str(exponent)
        if e in NOIR_RSA.get((param, scheme), ()):
            return "yes"
        hs = CIRCOM.get(("RSA", param, e, scheme))
        if hs is None:
            return "no"
        if hash_ == "?":
            return "maybe"
        return "yes" if hash_ in hs else "no"
    if key_type == "EC":
        if param in NOIR_CURVES:
            return "yes"
        hs = CIRCOM.get(("EC", param, "", "ecdsa"))
        if hs is None:
            return "no"
        return "maybe" if hash_ == "?" else ("yes" if hash_ in hs else "no")
    return "no"


def s2_dsc_supported_circom_only(key_type, param, exponent, scheme, hash_):
    param = _curve_norm(param)
    hs = CIRCOM.get((key_type, param, str(exponent) if key_type == "RSA" else "", scheme))
    if hs is None:
        return "no"
    return "maybe" if hash_ == "?" else ("yes" if hash_ in hs else "no")


# (c) rarimo/passport-contracts @ 49a66b380b7e46a465f3623424b89440f63de50d, contracts/certificate/signers: the CSCA -> DSC check is done in EVM contracts, not in a circuit.
#     CRSASigner (RSA PKCS#1 v1.5, HF = sha1/sha256/sha512), CRSAPSSSigner (sha256/sha384/sha512), CECDSA256Signer (secp256r1, brainpoolP256r1),
#     CECDSA384Signer (secp384r1, brainpoolP384r1), CECDSA512Signer (brainpoolP512r1).
EVM_CURVES = {"secp256r1 (P-256)", "brainpoolP256r1", "secp384r1 (P-384)", "brainpoolP384r1", "brainpoolP512r1"}


def s2_csca_evm_supported(key_type, param, scheme, hash_):
    if key_type == "RSA":
        if scheme == "pss":
            return hash_ in ("sha256", "sha384", "sha512", "?")
        return hash_ in ("sha1", "sha256", "sha512", "?")
    if key_type == "EC":
        return param in EVM_CURVES
    return False
