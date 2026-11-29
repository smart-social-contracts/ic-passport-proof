"""ECDSA over the NIST prime curves for synthetic documents: deterministic keys and signatures (RFC 6979)."""
import hashlib
import hmac

from synthetic_passport import der
from synthetic_passport.hashes import digest


class Curve:
    def __init__(self, name, oid, p, b, gx, gy, n):
        self.name, self.oid = name, oid
        self.p, self.a, self.b, self.g, self.n = p, p - 3, b, (gx, gy), n
        self.size = (p.bit_length() + 7) // 8

    def add(self, first, second):
        """Sum of two affine points; None is the point at infinity."""
        if first is None:
            return second
        if second is None:
            return first
        (x1, y1), (x2, y2) = first, second
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        if first == second:
            slope = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, self.p)
        else:
            slope = (y2 - y1) * pow(x2 - x1, -1, self.p)
        x3 = (slope * slope - x1 - x2) % self.p
        return x3, (slope * (x1 - x3) - y1) % self.p

    def multiply(self, scalar, point):
        result = None
        while scalar:
            if scalar & 1:
                result = self.add(result, point)
            point = self.add(point, point)
            scalar >>= 1
        return result


P256 = Curve(
    "P-256",
    "1.2.840.10045.3.1.7",
    0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)

P384 = Curve(
    "P-384",
    "1.3.132.0.34",
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
    0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
)

# ecdsa-with-SHA<n>
_SIGNATURE_OIDS = {
    "sha1": "1.2.840.10045.4.1",
    "sha224": "1.2.840.10045.4.3.1",
    "sha256": "1.2.840.10045.4.3.2",
    "sha384": "1.2.840.10045.4.3.3",
    "sha512": "1.2.840.10045.4.3.4",
}


class EcKey:
    def __init__(self, curve, secret):
        self.curve, self.d = curve, secret
        self.x, self.y = curve.multiply(secret, curve.g)
        self.size = curve.size

    def point_bytes(self):
        """X || Y, each in the curve's field size."""
        return self.x.to_bytes(self.size, "big") + self.y.to_bytes(self.size, "big")

    def public_key_bytes(self):
        """The uncompressed point: the content of the key's BIT STRING."""
        return b"\x04" + self.point_bytes()

    def public_key_info(self):
        """SubjectPublicKeyInfo with a named curve."""
        algorithm = der.sequence(der.oid("1.2.840.10045.2.1"), der.oid(self.curve.oid))
        return der.sequence(algorithm, der.bit_string(self.public_key_bytes()))

    def signature_algorithm(self, hash_name):
        return der.sequence(der.oid(_SIGNATURE_OIDS[hash_name]))

    def _nonce(self, hash_name, message_hash):
        """The per-signature secret of RFC 6979, section 3.2."""
        order = self.curve.n
        order_size = (order.bit_length() + 7) // 8

        def bits_to_int(data):
            value = int.from_bytes(data, "big")
            return value >> max(0, len(data) * 8 - order.bit_length())

        seed = self.d.to_bytes(order_size, "big") + (bits_to_int(message_hash) % order).to_bytes(order_size, "big")
        hash_size = hashlib.new(hash_name).digest_size
        v, k = b"\x01" * hash_size, b"\x00" * hash_size
        for separator in (b"\x00", b"\x01"):
            k = hmac.new(k, v + separator + seed, hash_name).digest()
            v = hmac.new(k, v, hash_name).digest()
        while True:
            candidate = b""
            while len(candidate) < order_size:
                v = hmac.new(k, v, hash_name).digest()
                candidate += v
            nonce = bits_to_int(candidate[:order_size])
            if 1 <= nonce < order:
                return nonce
            k = hmac.new(k, v + b"\x00", hash_name).digest()
            v = hmac.new(k, v, hash_name).digest()

    def sign_rs(self, hash_name, message):
        """The signature as the pair (r, s)."""
        order = self.curve.n
        message_hash = digest(hash_name, message)
        e = int.from_bytes(message_hash, "big") >> max(0, len(message_hash) * 8 - order.bit_length())
        nonce = self._nonce(hash_name, message_hash)
        r = self.curve.multiply(nonce, self.curve.g)[0] % order
        s = pow(nonce, -1, order) * (e + r * self.d) % order
        if r == 0 or s == 0:
            raise ValueError("degenerate signature; change the message")
        return r, s

    def sign(self, hash_name, message):
        """The signature as certificates and CMS carry it: DER SEQUENCE { r, s }."""
        r, s = self.sign_rs(hash_name, message)
        return der.sequence(der.integer(r), der.integer(s))


def generate(curve, drbg):
    """A key on `curve`, the same one for the same Drbg state."""
    # 64 extra bits make the reduction bias negligible
    return EcKey(curve, 1 + drbg.integer(curve.n.bit_length() + 64) % (curve.n - 1))

