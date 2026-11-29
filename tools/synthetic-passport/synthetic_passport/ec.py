"""ECDSA over the NIST and brainpool prime curves for synthetic documents: deterministic keys and signatures
(RFC 6979)."""
import hashlib
import hmac

from synthetic_passport import der
from synthetic_passport.hashes import digest


class Curve:
    def __init__(self, name, oid, p, a, b, gx, gy, n):
        self.name, self.oid = name, oid
        self.p, self.a, self.b, self.g, self.n = p, a, b, (gx, gy), n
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
    0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)

P384 = Curve(
    "P-384",
    "1.3.132.0.34",
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
    0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
)

P521 = Curve(
    "P-521",
    "1.3.132.0.35",
    (1 << 521) - 1,
    (1 << 521) - 4,
    0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
    0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
    0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
    0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
)

# RFC 5639
BRAINPOOL_P256R1 = Curve(
    "brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.7",
    0xA9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377,
    0x7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9,
    0x26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6,
    0x8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262,
    0x547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997,
    0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7,
)

BRAINPOOL_P384R1 = Curve(
    "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.11",
    0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53,
    0x7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826,
    0x04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11,
    0x1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E,
    0x8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315,
    0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565,
)

BRAINPOOL_P512R1 = Curve(
    "brainpoolP512r1",
    "1.3.36.3.3.2.8.1.1.13",
    0xAADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3,
    0x7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA,
    0x3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723,
    0x81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822,
    0x7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892,
    0xAADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069,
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
    """`explicit`: certificates and DG15 spell the curve out instead of naming it, as most real ones do."""

    def __init__(self, curve, secret, explicit=False):
        self.curve, self.d, self.explicit = curve, secret, explicit
        self.x, self.y = curve.multiply(secret, curve.g)
        self.size = curve.size

    def point_bytes(self):
        """X || Y, each in the curve's field size."""
        return self.x.to_bytes(self.size, "big") + self.y.to_bytes(self.size, "big")

    def public_key_bytes(self):
        """The uncompressed point: the content of the key's BIT STRING."""
        return b"\x04" + self.point_bytes()

    def _curve_parameters(self):
        """The curve by its OID, or as explicit ECParameters (ANSI X9.62) of a prime field with cofactor 1."""
        if not self.explicit:
            return der.oid(self.curve.oid)
        curve, size = self.curve, self.size
        coefficients = [der.octet_string(value.to_bytes(size, "big")) for value in (curve.a, curve.b)]
        base_point = b"\x04" + curve.g[0].to_bytes(size, "big") + curve.g[1].to_bytes(size, "big")
        return der.sequence(
            der.integer(1),
            der.sequence(der.oid("1.2.840.10045.1.1"), der.integer(curve.p)),
            der.sequence(*coefficients),
            der.octet_string(base_point),
            der.integer(curve.n),
            der.integer(1),
        )

    def public_key_info(self):
        """SubjectPublicKeyInfo."""
        algorithm = der.sequence(der.oid("1.2.840.10045.2.1"), self._curve_parameters())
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

    def sign_plain(self, hash_name, message):
        """The signature as a chip answers INTERNAL AUTHENTICATE: r || s (BSI TR-03111, section 5.2.1)."""
        r, s = self.sign_rs(hash_name, message)
        return r.to_bytes(self.size, "big") + s.to_bytes(self.size, "big")


def generate(curve, drbg, explicit=False):
    """A key on `curve`, the same one for the same Drbg state."""
    # 64 extra bits make the reduction bias negligible
    return EcKey(curve, 1 + drbg.integer(curve.n.bit_length() + 64) % (curve.n - 1), explicit)

