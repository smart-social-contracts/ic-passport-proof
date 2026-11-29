"""Just enough Candid for the registry's requester calls.

Encoding covers the argument types this client sends. Decoding is driven by the type table of the message itself,
so it reads any reply; record fields and variant cases come back by name for the names passed in (the registry's,
see registry.NAMES), and as their numeric hash otherwise.

Decoded values: nat and int types -> int, text -> str, bool, null -> None, principal -> Principal, blob (vec nat8)
-> bytes, vec -> list, opt -> None or the value, record -> dict, variant -> (case, value).
"""
from dataclasses import dataclass

from .principal import Principal


class CandidError(ValueError):
    pass


def idl_hash(name: str) -> int:
    h = 0
    for byte in name.encode():
        h = (h * 223 + byte) % 2**32
    return h


# Primitive types are negative opcodes.
NULL, BOOL, NAT, INT = -1, -2, -3, -4
NAT8, NAT16, NAT32, NAT64 = -5, -6, -7, -8
INT8, INT16, INT32, INT64 = -9, -10, -11, -12
FLOAT32, FLOAT64, TEXT, RESERVED, EMPTY, PRINCIPAL = -13, -14, -15, -16, -17, -24
OPT, VEC, RECORD, VARIANT = -18, -19, -20, -21
_FIXED = {NAT8: 1, NAT16: 2, NAT32: 4, NAT64: 8, INT8: 1, INT16: 2, INT32: 4, INT64: 8, FLOAT32: 4, FLOAT64: 8}


@dataclass(frozen=True)
class Record:
    fields: tuple  # ((name, type), ...)


@dataclass(frozen=True)
class Opt:
    inner: object


@dataclass(frozen=True)
class Vec:
    inner: object


BLOB = Vec(NAT8)


def leb128(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def sleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if (n == 0 and not byte & 0x40) or (n == -1 and byte & 0x40):
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


# ---------------------------------------------------------------------------------------------------- encoding


def encode(args) -> bytes:
    """args: [(type, value), ...]. Types are opcodes or Record/Opt/Vec."""
    table, refs = [], {}

    def ref(t):
        if isinstance(t, int):
            return t
        if t in refs:
            return refs[t]
        if isinstance(t, Record):
            inner = [(idl_hash(name), ref(ft)) for name, ft in t.fields]
            entry = sleb128(RECORD) + leb128(len(inner)) + b"".join(leb128(h) + sleb128(r) for h, r in sorted(inner))
        elif isinstance(t, (Opt, Vec)):
            entry = sleb128(OPT if isinstance(t, Opt) else VEC) + sleb128(ref(t.inner))
        else:
            raise CandidError("cannot encode type %r" % (t,))
        refs[t] = len(table)
        table.append(entry)
        return refs[t]

    types = [ref(t) for t, _ in args]
    values = b"".join(_value(t, v) for t, v in args)
    return b"DIDL" + leb128(len(table)) + b"".join(table) + leb128(len(types)) + b"".join(sleb128(t) for t in types) + values


def _value(t, v) -> bytes:
    if t in _FIXED and t in (NAT8, NAT16, NAT32, NAT64):
        return int(v).to_bytes(_FIXED[t], "little")
    if t == NAT:
        return leb128(v)
    if t == BOOL:
        return b"\x01" if v else b"\x00"
    if t == TEXT:
        data = v.encode()
        return leb128(len(data)) + data
    if t == PRINCIPAL:
        return b"\x01" + leb128(len(v.raw)) + v.raw
    if isinstance(t, Record):
        fields = sorted(((idl_hash(name), ft, v[name]) for name, ft in t.fields), key=lambda f: f[0])
        return b"".join(_value(ft, fv) for _, ft, fv in fields)
    if isinstance(t, Opt):
        return b"\x00" if v is None else b"\x01" + _value(t.inner, v)
    if isinstance(t, Vec):
        if t.inner == NAT8:
            return leb128(len(v)) + bytes(v)
        return leb128(len(v)) + b"".join(_value(t.inner, item) for item in v)
    raise CandidError("cannot encode a value of type %r" % (t,))


# ---------------------------------------------------------------------------------------------------- decoding


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.i = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.data):
            raise CandidError("message is truncated")
        chunk = self.data[self.i : self.i + n]
        self.i += n
        return chunk

    def uleb(self) -> int:
        n, shift = 0, 0
        while True:
            byte = self.take(1)[0]
            n |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return n
            if shift > 640:
                raise CandidError("LEB128 number too long")

    def sleb(self) -> int:
        n, shift = 0, 0
        while True:
            byte = self.take(1)[0]
            n |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return n - (1 << shift) if byte & 0x40 else n
            if shift > 640:
                raise CandidError("LEB128 number too long")


def decode(data: bytes, names=()) -> list:
    """Decodes a Candid message into its list of values. `names` are the field and case names to resolve."""
    by_hash = {idl_hash(n): n for n in names}
    r = _Reader(data)
    if r.take(4) != b"DIDL":
        raise CandidError("not a Candid message")
    table = []
    for _ in range(r.uleb()):
        op = r.sleb()
        if op in (OPT, VEC):
            table.append((op, r.sleb()))
        elif op in (RECORD, VARIANT):
            table.append((op, [(r.uleb(), r.sleb()) for _ in range(r.uleb())]))
        else:
            raise CandidError("type %d is not supported" % op)
    arg_types = [r.sleb() for _ in range(r.uleb())]

    def read(t, depth=0):
        if depth > 100:
            raise CandidError("nested too deeply")
        if t >= 0:
            if t >= len(table):
                raise CandidError("type index out of range")
            op, spec = table[t]
            if op == OPT:
                flag = r.take(1)[0]
                if flag > 1:
                    raise CandidError("bad opt flag")
                return read(spec, depth + 1) if flag else None
            if op == VEC:
                n = r.uleb()
                if spec == NAT8:
                    return r.take(n)
                if n > len(r.data):
                    raise CandidError("vector longer than the message")
                return [read(spec, depth + 1) for _ in range(n)]
            if op == RECORD:
                return {by_hash.get(h, h): read(ft, depth + 1) for h, ft in spec}
            index = r.uleb()
            if index >= len(spec):
                raise CandidError("variant index out of range")
            h, ft = spec[index]
            return (by_hash.get(h, h), read(ft, depth + 1))
        if t in _FIXED:
            raw = r.take(_FIXED[t])
            if t in (FLOAT32, FLOAT64):
                raise CandidError("floats are not supported")
            return int.from_bytes(raw, "little", signed=t in (INT8, INT16, INT32, INT64))
        if t == NAT:
            return r.uleb()
        if t == INT:
            return r.sleb()
        if t == BOOL:
            value = r.take(1)[0]
            if value > 1:
                raise CandidError("bad bool")
            return value == 1
        if t in (NULL, RESERVED):
            return None
        if t == TEXT:
            return r.take(r.uleb()).decode()
        if t == PRINCIPAL:
            if r.take(1)[0] != 1:
                raise CandidError("opaque principal references are not supported")
            return Principal(r.take(r.uleb()))
        raise CandidError("type %d is not supported" % t)

    values = [read(t) for t in arg_types]
    if r.i != len(data):
        raise CandidError("trailing bytes after the values")
    return values
