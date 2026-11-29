"""The two inter-canister calls of the registry, encoded by hand (Basilisk's template mode offers only call_raw):

- verifier.verify(text, blob, blob) -> (variant { Ok : null; Err : text })
- management canister raw_rand() -> (blob)

The decoder reads the type table, so it accepts any valid encoding of those reply types, and refuses anything else.
It also reads the first argument of an incoming call (a request id), for inspect_message.
"""
MAGIC = b"DIDL"

T_NULL, T_BOOL, T_NAT8, T_NAT64, T_TEXT, T_OPT, T_VEC, T_RECORD, T_VARIANT = -1, -2, -5, -8, -15, -18, -19, -20, -21
_PRIMITIVE_OK = {T_NULL, T_BOOL, T_NAT8, T_TEXT}


def idl_hash(name):
    h = 0
    for b in name.encode("utf-8"):
        h = (h * 223 + b) & 0xFFFFFFFF
    return h


HASH_OK = idl_hash("Ok")
HASH_ERR = idl_hash("Err")


def leb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def encode_verify_args(circuit_id, proof, public_inputs):
    """Candid for (text, blob, blob)."""
    t = circuit_id.encode("utf-8")
    return (
        MAGIC
        + b"\x01\x6d\x7b"  # type table: one entry, vec nat8
        + b"\x03\x71\x00\x00"  # three args: text, type 0, type 0
        + leb(len(t)) + t
        + leb(len(proof)) + proof
        + leb(len(public_inputs)) + public_inputs
    )


EMPTY_ARGS = MAGIC + b"\x00\x00"


class _Reader:
    def __init__(self, data):
        self.d = data
        self.i = 0

    def byte(self):
        if self.i >= len(self.d):
            raise ValueError("candid: truncated")
        b = self.d[self.i]
        self.i += 1
        return b

    def uleb(self):
        n = shift = 0
        while True:
            b = self.byte()
            n |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                return n
            if shift > 63:
                raise ValueError("candid: leb128 too long")

    def sleb(self):
        n = shift = 0
        while True:
            b = self.byte()
            n |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                if b & 0x40:
                    n -= 1 << shift
                return n
            if shift > 63:
                raise ValueError("candid: leb128 too long")

    def take(self, n):
        if self.i + n > len(self.d):
            raise ValueError("candid: truncated")
        b = self.d[self.i:self.i + n]
        self.i += n
        return b


def _parse_header(data):
    r = _Reader(data)
    if r.take(4) != MAGIC:
        raise ValueError("candid: bad magic")
    table = []
    for _ in range(r.uleb()):
        op = r.sleb()
        if op in (T_OPT, T_VEC):
            table.append((op, r.sleb()))
        elif op in (T_RECORD, T_VARIANT):
            fields = [(r.uleb(), r.sleb()) for _ in range(r.uleb())]
            table.append((op, fields))
        else:
            raise ValueError("candid: unsupported type %d" % op)
    args = [r.sleb() for _ in range(r.uleb())]
    return r, table, args


def _resolve(table, t):
    if t >= 0:
        if t >= len(table):
            raise ValueError("candid: bad type index")
        return table[t]
    if t not in _PRIMITIVE_OK:
        raise ValueError("candid: unsupported type %d" % t)
    return (t, None)


def _is_blob(table, t):
    op, inner = _resolve(table, t)
    return op == T_VEC and inner == T_NAT8


def decode_blob_reply(data):
    """Bytes of a `(blob)` reply."""
    r, table, args = _parse_header(data)
    if len(args) != 1 or not _is_blob(table, args[0]):
        raise ValueError("candid: expected (blob)")
    return bytes(r.take(r.uleb()))


def decode_unit_result_reply(data):
    """(True, None) or (False, message) for a `(variant { Ok : null; Err : text })` reply."""
    r, table, args = _parse_header(data)
    if len(args) != 1:
        raise ValueError("candid: expected one value")
    op, fields = _resolve(table, args[0])
    if op != T_VARIANT:
        raise ValueError("candid: expected a variant")
    k = r.uleb()
    if k >= len(fields):
        raise ValueError("candid: variant index out of range")
    h, ft = fields[k]
    if h == HASH_OK and ft == T_NULL:
        return True, None
    if h == HASH_ERR and ft == T_TEXT:
        return False, bytes(r.take(r.uleb())).decode("utf-8", "replace")
    raise ValueError("candid: expected variant { Ok : null; Err : text }")


def first_nat64_arg(data):
    """The first argument of a call, if it is a nat64; None for anything else, including an encoding this reader does
    not know. Used by inspect_message, which only ever drops a call it has understood."""
    try:
        r, _, args = _parse_header(data)
        if not args or args[0] != T_NAT64:
            return None
        return int.from_bytes(r.take(8), "little")
    except ValueError:
        return None
