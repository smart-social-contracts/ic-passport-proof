"""Strict base64 and the few X.509 fields the registry reads from a CSCA certificate: subject country, validity and
public key. It does not verify signatures: a CSCA is trusted because a controller applied it (R16).
"""
from . import dates

_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_B64_VAL = {c: i for i, c in enumerate(_B64)}


def b64decode_strict(s):
    """Standard base64 with padding; any other character, missing padding or non-zero pad bits is an error."""
    if not isinstance(s, str) or len(s) % 4:
        raise ValueError("base64: length is not a multiple of 4")
    pad = len(s) - len(s.rstrip("="))
    if pad > 2:
        raise ValueError("base64: bad padding")
    body = s[: len(s) - pad]
    out = bytearray()
    acc = bits = 0
    val = _B64_VAL
    for c in body:
        v = val.get(c)
        if v is None:
            raise ValueError("base64: invalid character")
        acc = (acc << 6) | v
        bits += 6
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if acc & ((1 << bits) - 1):
        raise ValueError("base64: non-zero pad bits")
    return bytes(out)


def _tlv(data, i):
    """(tag, value_start, value_end) of the DER element at i. Single-byte tags, minimal definite lengths only."""
    if i + 2 > len(data):
        raise ValueError("DER: truncated")
    tag = data[i]
    if tag & 0x1F == 0x1F:
        raise ValueError("DER: multi-byte tag")
    n = data[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or j + k > len(data):
            raise ValueError("DER: bad length")
        n = int.from_bytes(data[j:j + k], "big")
        if n < 0x80 or (k > 1 and n < 1 << (8 * (k - 1))):
            raise ValueError("DER: length not minimal")
        j += k
    if j + n > len(data):
        raise ValueError("DER: truncated")
    return tag, j, j + n


def _children(data, start, end):
    out = []
    i = start
    while i < end:
        tag, s, e = _tlv(data, i)
        if e > end:
            raise ValueError("DER: element overruns its parent")
        out.append((tag, i, s, e))
        i = e
    return out


OID_COUNTRY = bytes([0x55, 0x04, 0x06])  # 2.5.4.6


def _parse_time(tag, raw):
    """(YYYYMMDD, Unix seconds) of a UTCTime or GeneralizedTime in UTC."""
    s = raw.decode("ascii")
    if tag == 0x17 and len(s) == 13 and s.endswith("Z") and s[:12].isdigit():  # UTCTime YYMMDDHHMMSSZ
        yy = int(s[0:2])
        s = ("19" if yy >= 50 else "20") + s
    elif not (tag == 0x18 and len(s) == 15 and s.endswith("Z") and s[:14].isdigit()):  # GeneralizedTime
        raise ValueError("X.509: unsupported time format")
    ymd = int(s[0:8])
    day = dates.day_of_yyyymmdd(ymd)
    hh, mm, ss = int(s[8:10]), int(s[10:12]), int(s[12:14])
    if day is None or hh > 23 or mm > 59 or ss > 59:
        raise ValueError("X.509: invalid time")
    return ymd, day * 86400 + hh * 3600 + mm * 60 + ss


OID_RSA = bytes.fromhex("2a864886f70d010101")  # 1.2.840.113549.1.1.1 rsaEncryption
OID_RSA_PSS = bytes.fromhex("2a864886f70d01010a")  # 1.2.840.113549.1.1.10 id-RSASSA-PSS
OID_EC = bytes.fromhex("2a8648ce3d0201")  # 1.2.840.10045.2.1 id-ecPublicKey


def _public_key(der, spki):
    """(kind, key, RSA exponent or None): the key as the circuits take it (ipp_crypto/csca.py), the RSA modulus
    big-endian in key-size bytes or the EC point's X || Y."""
    parts = _children(der, spki[2], spki[3])
    if len(parts) != 2 or parts[0][0] != 0x30 or parts[1][0] != 0x03:
        raise ValueError("X.509: bad SubjectPublicKeyInfo")
    alg = _children(der, parts[0][2], parts[0][3])
    if not alg or alg[0][0] != 0x06:
        raise ValueError("X.509: bad key algorithm")
    oid = der[alg[0][2]:alg[0][3]]
    bits = der[parts[1][2]:parts[1][3]]
    if not bits or bits[0] != 0:
        raise ValueError("X.509: bad key bit string")
    key = bits[1:]
    if oid in (OID_RSA, OID_RSA_PSS):
        tag, s, e = _tlv(key, 0)
        if tag != 0x30 or e != len(key):
            raise ValueError("X.509: bad RSA key")
        ints = _children(key, s, e)
        if len(ints) != 2 or ints[0][0] != 0x02 or ints[1][0] != 0x02:
            raise ValueError("X.509: bad RSA key")
        n = key[ints[0][2]:ints[0][3]]
        if not n or n[0] & 0x80 or (len(n) > 1 and n[0] == 0 and not n[1] & 0x80):
            raise ValueError("X.509: bad RSA modulus (negative or not minimal)")
        if n[0] == 0:
            n = n[1:]
        if len(n) < 64:
            raise ValueError("X.509: RSA modulus too short")
        ev = key[ints[1][2]:ints[1][3]]
        if not ev or ev[0] & 0x80 or (len(ev) > 1 and ev[0] == 0 and not ev[1] & 0x80):
            raise ValueError("X.509: bad RSA exponent (negative or not minimal)")
        return "rsa", bytes(n), int.from_bytes(ev, "big")
    if oid == OID_EC:
        if len(key) < 3 or key[0] != 0x04 or len(key) % 2 == 0:
            raise ValueError("X.509: only uncompressed EC points are supported")
        return "ec", bytes(key[1:]), None
    raise ValueError("X.509: unsupported key algorithm")


def parse_certificate(der):
    """country (C=, upper case, or None), not_before / not_after (YYYYMMDD), not_after_unix, key_kind,
    public_key and rsa_exponent (None for EC) of a certificate."""
    tag, s, e = _tlv(der, 0)
    if tag != 0x30 or e != len(der):
        raise ValueError("X.509: not one DER SEQUENCE")
    top = _children(der, s, e)
    if len(top) != 3 or top[0][0] != 0x30:
        raise ValueError("X.509: not a certificate")
    tbs = _children(der, top[0][2], top[0][3])
    if tbs and tbs[0][0] == 0xA0:
        tbs = tbs[1:]
    if len(tbs) < 6:
        raise ValueError("X.509: tbsCertificate too short")
    serial, sig_alg, issuer, validity, subject, spki = tbs[:6]
    if serial[0] != 0x02 or sig_alg[0] != 0x30 or issuer[0] != 0x30 or validity[0] != 0x30:
        raise ValueError("X.509: bad tbsCertificate")
    if subject[0] != 0x30 or spki[0] != 0x30:
        raise ValueError("X.509: bad subject or key")
    times = _children(der, validity[2], validity[3])
    if len(times) != 2:
        raise ValueError("X.509: bad validity")
    not_before, _ = _parse_time(times[0][0], der[times[0][2]:times[0][3]])
    not_after, not_after_unix = _parse_time(times[1][0], der[times[1][2]:times[1][3]])
    country = None
    for rdn in _children(der, subject[2], subject[3]):
        if rdn[0] != 0x31:
            raise ValueError("X.509: bad subject")
        for atv in _children(der, rdn[2], rdn[3]):
            parts = _children(der, atv[2], atv[3])
            if atv[0] != 0x30 or len(parts) != 2 or parts[0][0] != 0x06:
                raise ValueError("X.509: bad subject attribute")
            if der[parts[0][2]:parts[0][3]] == OID_COUNTRY:
                if parts[1][0] not in (0x13, 0x0C):  # PrintableString, UTF8String
                    raise ValueError("X.509: bad country")
                country = der[parts[1][2]:parts[1][3]].decode("ascii").upper()
    kind, key, exponent = _public_key(der, spki)
    return {
        "country": country,
        "not_before": not_before,
        "not_after": not_after,
        "not_after_unix": not_after_unix,
        "key_kind": kind,
        "public_key": key,
        "rsa_exponent": exponent,
    }
