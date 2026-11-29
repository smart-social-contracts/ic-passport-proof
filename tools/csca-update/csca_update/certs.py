"""X.509 certificates as the tool needs them: identity, validity, a readable description and signature checks.

Everything here parses untrusted bytes. A certificate or signature we cannot read raises CscaUpdateError.
"""
import functools
import hashlib
import json
import os

from asn1crypto import keys, x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from .errors import CscaUpdateError

# The digests we accept in the signatures that make a list trusted. SHA-1 and MD5 are refused.
DIGESTS = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}

# Most CSCAs with an EC key write the curve out in full instead of naming it. known_curves.json holds the
# parameters of the curves that can occur (generated from OpenSSL by spikes/coverage/gen_known_curves.py).
_KNOWN_CURVES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known_curves.json")
_OPENSSL_TO_ASN1CRYPTO = {"prime192v1": "secp192r1", "prime256v1": "secp256r1"}
_NIST_NAMES = {"secp192r1": "P-192", "secp224r1": "P-224", "secp256r1": "P-256", "secp384r1": "P-384",
               "secp521r1": "P-521"}


@functools.lru_cache(maxsize=None)
def _explicit_curves():
    """Map (p, a, b, gx, gy, n, h) of each known curve to its asn1crypto name."""
    with open(_KNOWN_CURVES_FILE, encoding="utf8") as f:
        raw = json.load(f)
    table = {}
    for openssl_name, d in raw.items():
        numbers = tuple(int(d[k], 16) for k in ("p", "a", "b", "gx", "gy", "n"))
        table[numbers + (d["h"],)] = _OPENSSL_TO_ASN1CRYPTO.get(openssl_name, openssl_name.lower())
    return table


def _curve_name(spki):
    """Name of the curve of an EC public key, whether the key names it or writes it out. None if unknown."""
    params = spki["algorithm"]["parameters"]
    if params.name == "named":
        return params.native
    if params.name != "specified":
        return None
    try:
        spec = params.chosen
        field = spec["field_id"]["parameters"].native
        a = int.from_bytes(spec["curve"]["a"].native, "big")
        b = int.from_bytes(spec["curve"]["b"].native, "big")
        base = spec["base"].native
        half = (len(base) - 1) // 2
        gx, gy = int.from_bytes(base[1:1 + half], "big"), int.from_bytes(base[1 + half:], "big")
        return _explicit_curves().get((field, a, b, gx, gy, spec["order"].native, spec["cofactor"].native or 1))
    except (ValueError, TypeError, KeyError):
        return None


def _curve_label(name):
    return _NIST_NAMES.get(name, name.replace("brainpoolp", "brainpoolP"))


def _describe_key(spki):
    if spki.algorithm == "rsa":
        return f"RSA {spki['public_key'].parsed['modulus'].native.bit_length()}"
    if spki.algorithm == "ec":
        name = _curve_name(spki)
        return f"EC {_curve_label(name)}" if name else "EC unknown-curve"
    return spki.algorithm.upper()


def _load_public_key(spki):
    """The key as a `cryptography` object. Explicit curve parameters are rewritten to the curve's name first."""
    if spki.algorithm == "ec" and spki["algorithm"]["parameters"].name == "specified":
        name = _curve_name(spki)
        if name is None:
            raise CscaUpdateError("EC key with curve parameters that match no known curve")
        spki = keys.PublicKeyInfo({
            "algorithm": {"algorithm": "ec", "parameters": keys.ECDomainParameters(("named", name))},
            "public_key": keys.ECPointBitString(spki["public_key"].native)})
    try:
        return load_der_public_key(spki.dump())
    except (ValueError, UnsupportedAlgorithm) as e:
        raise CscaUpdateError(f"public key not supported: {e}") from e


def _signature_scheme(algo, default_digest):
    """(family, digest, pss salt length, mgf digest) asked for by an asn1crypto SignedDigestAlgorithm."""
    if algo["algorithm"].native == "rsassa_pss":
        p = algo["parameters"]
        return ("RSA-PSS", p["hash_algorithm"]["algorithm"].native, p["salt_length"].native,
                p["mask_gen_algorithm"]["parameters"]["algorithm"].native)
    family = {"rsassa_pkcs1v15": "RSA", "ecdsa": "ECDSA"}.get(algo.signature_algo, algo.signature_algo)
    try:
        digest = algo.hash_algo
    except ValueError:  # a bare "rsaEncryption" names no digest; the CMS signer info gives it separately
        digest = default_digest
    return family, digest, None, None


def verify_signature(public_key, algo, default_digest, signature, data):
    """Return if `signature` over `data` verifies under `public_key`, else raise CscaUpdateError."""
    try:
        family, digest, salt, mgf = _signature_scheme(algo, default_digest)
    except (ValueError, TypeError, KeyError) as e:
        raise CscaUpdateError(f"unsupported signature algorithm: {e}") from e
    if digest not in DIGESTS or (family == "RSA-PSS" and mgf not in DIGESTS):
        raise CscaUpdateError(f"signature digest {digest} is not accepted (only {', '.join(DIGESTS)})")
    h = DIGESTS[digest]()
    try:
        if family == "RSA" and isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, data, padding.PKCS1v15(), h)
        elif family == "RSA-PSS" and isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, data, padding.PSS(padding.MGF1(DIGESTS[mgf]()), salt), h)
        elif family == "ECDSA" and isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, data, ec.ECDSA(h))
        else:
            raise CscaUpdateError(f"{family} signature does not fit a {type(public_key).__name__} key")
    except InvalidSignature:
        raise CscaUpdateError("signature does not verify") from None


def hex_sha256(data):
    return hashlib.sha256(data).hexdigest()


class Cert:
    """One certificate: its DER, fingerprint, country, validity and a readable description."""

    def __init__(self, der):
        self.der = der
        self.sha256 = hex_sha256(der)
        try:  # asn1crypto parses lazily, so touch every field we use; any failure means "unreadable"
            self.asn1 = x509.Certificate.load(der)
            tbs = self.asn1["tbs_certificate"]
            self.subject = tbs["subject"].human_friendly
            self.country = _country(tbs["subject"])
            self.not_before = tbs["validity"]["not_before"].native
            self.not_after = tbs["validity"]["not_after"].native
            self.spki = tbs["subject_public_key_info"]
            self.key = _describe_key(self.spki)
            self.rsa_exponent = (self.spki["public_key"].parsed["public_exponent"].native
                                 if self.spki.algorithm in ("rsa", "rsassa_pss") else None)
            self.signature = _describe_signature(self.asn1["signature_algorithm"])
        except Exception as e:  # noqa: BLE001  asn1crypto raises ValueError, TypeError, KeyError, ... on bad input
            raise CscaUpdateError(f"unreadable certificate: {e}") from e

    def public_key(self):
        return _load_public_key(self.spki)

    def valid_at(self, when):
        return self.not_before <= when <= self.not_after

    def issued_by(self, issuer):
        """True if `issuer`'s key verifies this certificate's signature (names are not compared)."""
        try:
            verify_signature(issuer.public_key(), self.asn1["signature_algorithm"], None,
                             self.asn1["signature_value"].native, self.asn1["tbs_certificate"].dump())
        except CscaUpdateError:
            return False
        return True


def _country(name):
    """The C= value of a distinguished name in upper case, or "" if it has none (a few CSCAs write c=de)."""
    for rdn in name.chosen:
        for attribute in rdn:
            if attribute["type"].native == "country_name":
                return str(attribute["value"].native).strip().upper()
    return ""


def _describe_signature(algo):
    try:
        family, digest, salt, mgf = _signature_scheme(algo, None)
    except (ValueError, TypeError, KeyError):  # only a description: an odd algorithm must not hide the certificate
        return str(algo["algorithm"].native)
    if family == "RSA-PSS":
        return f"RSA-PSS/{digest}/MGF1-{mgf}/salt{salt}"
    return f"{family}/{digest}"

