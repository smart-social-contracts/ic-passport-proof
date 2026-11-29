"""The BLS signature check of IC certificates: BLS12-381 with the signature in G1 (48 bytes) and the public key in G2
(96 bytes), messages hashed to G1 with BLS12381G1_XMD:SHA-256_SSWU_RO_ (RFC 9380) and the IC's domain tag.

The curve arithmetic and the pairing are py_ecc's (Ethereum Foundation, MIT), from its `optimized_bls12_381` module
only: py_ecc's own BLS ciphersuites put signatures in G2, the other way round from the IC. What is here is the glue
RFC 9380 and the zcash point encoding describe: hashing to G1, decompressing points, and the pairing equation.
Pure Python: one check takes about a second.
"""
import hashlib

from py_ecc.fields import optimized_bls12_381_FQ as FQ, optimized_bls12_381_FQ2 as FQ2, optimized_bls12_381_FQ12 as FQ12
from py_ecc.optimized_bls12_381 import (
    G2,
    add,
    b,
    b2,
    curve_order,
    field_modulus as P,
    final_exponentiate,
    is_inf,
    is_on_curve,
    iso_map_G1,
    multiply,
    multiply_clear_cofactor_G1,
    neg,
    optimized_swu_G1,
    pairing,
)

DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"


def verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """True if `signature` (48 bytes) is the signature of `message` under `public_key` (96 bytes)."""
    try:
        sig = decompress_g1(signature)
        key = decompress_g2(public_key)
    except ValueError:
        return False
    if is_inf(sig) or is_inf(key):
        return False
    # e(sig, g2) == e(H(m), key)  <=>  e(-sig, g2) * e(H(m), key) == 1
    product = pairing(G2, neg(sig), final_exponentiate=False) * pairing(key, hash_to_g1(message, DST), final_exponentiate=False)
    return final_exponentiate(product) == FQ12.one()


def expand_message_xmd(msg: bytes, dst: bytes, length: int) -> bytes:
    """RFC 9380 section 5.3.1, with SHA-256."""
    ell = -(-length // 32)
    if ell > 255 or len(dst) > 255:
        raise ValueError("expand_message_xmd: input too long")
    dst_prime = dst + bytes([len(dst)])
    b0 = hashlib.sha256(bytes(64) + msg + length.to_bytes(2, "big") + b"\x00" + dst_prime).digest()
    blocks = [hashlib.sha256(b0 + b"\x01" + dst_prime).digest()]
    for i in range(2, ell + 1):
        mixed = bytes(x ^ y for x, y in zip(b0, blocks[-1]))
        blocks.append(hashlib.sha256(mixed + bytes([i]) + dst_prime).digest())
    return b"".join(blocks)[:length]


def hash_to_g1(msg: bytes, dst: bytes):
    """RFC 9380 hash_to_curve for BLS12381G1_XMD:SHA-256_SSWU_RO_: two field elements, SSWU on the 11-isogenous
    curve, the isogeny, the sum, then clearing the cofactor."""
    uniform = expand_message_xmd(msg, dst, 128)
    u0, u1 = (FQ(int.from_bytes(uniform[i : i + 64], "big") % P) for i in (0, 64))
    q0 = iso_map_G1(*optimized_swu_G1(u0))
    q1 = iso_map_G1(*optimized_swu_G1(u1))
    return multiply_clear_cofactor_G1(add(q0, q1))


def _flags(first_byte: int):
    return bool(first_byte & 0x80), bool(first_byte & 0x40), bool(first_byte & 0x20)


def decompress_g1(data: bytes):
    """A compressed G1 point (zcash encoding), checked to be on the curve and in the prime-order subgroup."""
    if len(data) != 48:
        raise ValueError("a G1 point has 48 bytes")
    compressed, infinity, sign = _flags(data[0])
    if not compressed:
        raise ValueError("G1 point is not compressed")
    x = int.from_bytes(data, "big") & ((1 << 381) - 1)
    if infinity:
        if sign or x:
            raise ValueError("bad point at infinity")
        return (FQ.one(), FQ.one(), FQ.zero())
    if x >= P:
        raise ValueError("G1 x is not a field element")
    rhs = (pow(x, 3, P) + 4) % P
    y = pow(rhs, (P + 1) // 4, P)
    if y * y % P != rhs:
        raise ValueError("G1 x is not on the curve")
    if (y * 2 > P) != sign:  # the sign bit says whether y is the larger of y and -y
        y = P - y
    point = (FQ(x), FQ(y), FQ.one())
    if not is_on_curve(point, b) or not is_inf(multiply(point, curve_order)):
        raise ValueError("G1 point is not in the subgroup")
    return point


_FQ2_ORDER = P**2 - 1
_EIGHTH_ROOTS = [FQ2([1, 1]) ** ((_FQ2_ORDER * k) // 8) for k in range(8)]


def _sqrt_fq2(value):
    candidate = value ** ((_FQ2_ORDER + 8) // 16)
    check = candidate**2 / value
    if check not in _EIGHTH_ROOTS[::2]:
        return None
    return candidate / _EIGHTH_ROOTS[_EIGHTH_ROOTS.index(check) // 2]


def decompress_g2(data: bytes):
    """A compressed G2 point: c1 (with the flags) then c0, 48 bytes each; checked like decompress_g1."""
    if len(data) != 96:
        raise ValueError("a G2 point has 96 bytes")
    compressed, infinity, sign = _flags(data[0])
    if not compressed or data[48] & 0xE0:
        raise ValueError("G2 point is not compressed")
    x1 = int.from_bytes(data[:48], "big") & ((1 << 381) - 1)
    x0 = int.from_bytes(data[48:], "big")
    if infinity:
        if sign or x0 or x1:
            raise ValueError("bad point at infinity")
        return (FQ2.one(), FQ2.one(), FQ2.zero())
    if x0 >= P or x1 >= P:
        raise ValueError("G2 x is not a field element")
    x = FQ2([x0, x1])
    y = _sqrt_fq2(x**3 + b2)
    if y is None:
        raise ValueError("G2 x is not on the curve")
    y0, y1 = (int(c) for c in y.coeffs)
    larger = (y1 * 2 > P) if y1 else (y0 * 2 > P)
    if larger != sign:
        y = -y
    point = (x, y, FQ2.one())
    if not is_on_curve(point, b2) or not is_inf(multiply(point, curve_order)):
        raise ValueError("G2 point is not in the subgroup")
    return point
