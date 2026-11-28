"""Micro benchmarks for work the canister may do outside ZK: checking certificate signatures, hashing."""
import hashlib

import vectors as V

# PKCS#1 v1.5 DigestInfo prefix for SHA-256
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_pkcs1_sha256_verify(n, e, sig, msg):
    k = (n.bit_length() + 7) // 8
    em = pow(sig, e, n).to_bytes(k, "big")
    digest = hashlib.sha256(msg).digest()
    expected = b"\x00\x01" + b"\xff" * (k - 3 - len(_SHA256_PREFIX) - 32) + b"\x00" + _SHA256_PREFIX + digest
    return em == expected


# NIST P-256, plain Python ints, Jacobian coordinates
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _dbl(p):
    x, y, z = p
    if y == 0:
        return (0, 1, 0)
    yy = y * y % P; s = 4 * x * yy % P; zz = z * z % P
    m = (3 * x * x + A * zz * zz) % P
    x3 = (m * m - 2 * s) % P
    return (x3, (m * (s - x3) - 8 * yy * yy) % P, 2 * y * z % P)


def _add(p, q):
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    z1z1 = p[2] * p[2] % P; z2z2 = q[2] * q[2] % P
    u1 = p[0] * z2z2 % P; u2 = q[0] * z1z1 % P
    s1 = p[1] * q[2] * z2z2 % P; s2 = q[1] * p[2] * z1z1 % P
    if u1 == u2:
        return _dbl(p) if s1 == s2 else (0, 1, 0)
    h = u2 - u1; r = s2 - s1; hh = h * h % P; hhh = h * hh % P
    x3 = (r * r - hhh - 2 * u1 * hh) % P
    return (x3, (r * (u1 * hh - x3) - s1 * hhh) % P, h * p[2] * q[2] % P)


def _mul2(k1, p1, k2, p2):
    """k1*p1 + k2*p2 (Shamir's trick)."""
    both = _add(p1, p2); acc = (0, 1, 0)
    for i in range(max(k1.bit_length(), k2.bit_length()) - 1, -1, -1):
        acc = _dbl(acc)
        b1, b2 = (k1 >> i) & 1, (k2 >> i) & 1
        if b1 and b2:
            acc = _add(acc, both)
        elif b1:
            acc = _add(acc, p1)
        elif b2:
            acc = _add(acc, p2)
    return acc


def ecdsa_p256_sha256_verify(qx, qy, r, s, msg):
    if not (0 < r < N and 0 < s < N):
        return False
    if (qy * qy - qx * qx * qx - A * qx - 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B) % P:
        return False
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    w = pow(s, -1, N)
    x, y, z = _mul2(e * w % N, (GX, GY, 1), r * w % N, (qx, qy, 1))
    if z == 0:
        return False
    zi = pow(z, -1, P)
    return (x * zi * zi % P) % N == r


def run(name):
    if name == "rsa4096_pkcs1_sha256_verify":
        return rsa_pkcs1_sha256_verify(V.RSA_N, V.RSA_E, V.RSA_SIG, V.MSG)
    if name == "ecdsa_p256_sha256_verify":
        return ecdsa_p256_sha256_verify(V.P256_QX, V.P256_QY, V.P256_R, V.P256_S, V.MSG)
    if name == "ecdsa_p256_tampered":
        return not ecdsa_p256_sha256_verify(V.P256_QX, V.P256_QY, V.P256_R, V.P256_S, V.MSG + b"x")
    if name == "sha256_64k":
        return len(hashlib.sha256(b"\x5a" * 65536).digest()) == 32
    raise ValueError("unknown micro benchmark " + name)
