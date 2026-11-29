"""RSA for synthetic documents: deterministic key generation, PKCS#1 v1.5 and ISO/IEC 9796-2 signatures."""
import math

from synthetic_passport import der
from synthetic_passport.hashes import OIDS, digest

_SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p**0.5) + 1, 2))]

# sha<n>WithRSAEncryption
_PKCS1_SIGNATURE_OIDS = {
    "sha1": "1.2.840.113549.1.1.5",
    "sha256": "1.2.840.113549.1.1.11",
    "sha384": "1.2.840.113549.1.1.12",
    "sha512": "1.2.840.113549.1.1.13",
}

# ISO/IEC 9796-2 trailers as ICAO 9303-11 section 6.1.2.2 lists them. SHA-1 also has the one-byte form BC.
ISO9796_TRAILERS = {
    "sha1": b"\x33\xcc",
    "sha224": b"\x38\xcc",
    "sha256": b"\x34\xcc",
    "sha384": b"\x36\xcc",
    "sha512": b"\x35\xcc",
}
ISO9796_IMPLICIT_SHA1_TRAILER = b"\xbc"


def _is_probable_prime(candidate, drbg):
    if any(candidate % p == 0 for p in _SMALL_PRIMES):
        return False
    odd, twos = candidate - 1, 0
    while odd % 2 == 0:
        odd //= 2
        twos += 1
    for _ in range(24):  # Miller-Rabin; error below 4^-24 per composite
        base = 2 + drbg.integer(candidate.bit_length() - 2)
        x = pow(base, odd, candidate)
        if x in (1, candidate - 1):
            continue
        for _ in range(twos - 1):
            x = pow(x, 2, candidate)
            if x == candidate - 1:
                break
        else:
            return False
    return True


def _prime(bits, exponent, drbg):
    while True:
        # the two top bits make the product of two such primes exactly 2 * bits long
        candidate = drbg.integer(bits) | (0b11 << (bits - 2)) | 1
        if math.gcd(candidate - 1, exponent) == 1 and _is_probable_prime(candidate, drbg):
            return candidate


class RsaKey:
    def __init__(self, p, q, e):
        self.p, self.q, self.e = p, q, e
        self.n = p * q
        self.d = pow(e, -1, math.lcm(p - 1, q - 1))
        self.size = (self.n.bit_length() + 7) // 8

    def modulus_bytes(self):
        return self.n.to_bytes(self.size, "big")

    def public_key_bytes(self):
        """RSAPublicKey: the content of the key's BIT STRING."""
        return der.sequence(der.integer(self.n), der.integer(self.e))

    def public_key_info(self):
        """SubjectPublicKeyInfo."""
        algorithm = der.sequence(der.oid("1.2.840.113549.1.1.1"), der.null())
        return der.sequence(algorithm, der.bit_string(self.public_key_bytes()))

    def signature_algorithm(self, hash_name):
        return der.sequence(der.oid(_PKCS1_SIGNATURE_OIDS[hash_name]), der.null())

    def _private_operation(self, block):
        return pow(int.from_bytes(block, "big"), self.d, self.n).to_bytes(self.size, "big")

    def sign(self, hash_name, message):
        """RSASSA-PKCS1-v1_5 (RFC 8017, section 8.2)."""
        digest_info = der.sequence(
            der.sequence(der.oid(OIDS[hash_name]), der.null()), der.octet_string(digest(hash_name, message))
        )
        padding = b"\xff" * (self.size - len(digest_info) - 3)
        return self._private_operation(b"\x00\x01" + padding + b"\x00" + digest_info)

    def sign_iso9796_2(self, hash_name, nonce_source, challenge, implicit_trailer=False):
        """ISO/IEC 9796-2 scheme 1 with partial recovery, as a chip answers INTERNAL AUTHENTICATE.

        The signed block is 6A || M1 || hash(M1 || challenge) || trailer, with M1 a nonce of the chip that fills
        the block. `nonce_source` is a Drbg that supplies M1.
        """
        if implicit_trailer and hash_name != "sha1":
            raise ValueError("only SHA-1 has the one-byte trailer")
        trailer = ISO9796_IMPLICIT_SHA1_TRAILER if implicit_trailer else ISO9796_TRAILERS[hash_name]
        hash_size = len(digest(hash_name, b""))
        m1 = nonce_source.bytes(self.size - 1 - hash_size - len(trailer))
        return self._private_operation(b"\x6a" + m1 + digest(hash_name, m1 + challenge) + trailer)


def generate(bits, exponent, drbg):
    """An RSA key of exactly `bits` bits, the same one for the same Drbg state."""
    p = _prime(bits // 2, exponent, drbg)
    q = _prime(bits // 2, exponent, drbg)
    while q == p:
        q = _prime(bits // 2, exponent, drbg)
    return RsaKey(p, q, exponent)
