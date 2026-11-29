"""The part of CBOR (RFC 8949) the IC's HTTP interface uses: unsigned integers, byte and text strings, arrays and maps
(also of indefinite length, which replicas use), tags (skipped) and the simple values false, true and null. No floats,
no indefinite-length strings. Bounded, so a hostile answer cannot make the decoder run away."""

MAX_DEPTH = 64


class CborError(ValueError):
    pass


def encode(value) -> bytes:
    if isinstance(value, bool) or value is None:
        raise CborError("booleans and null are not sent")
    if isinstance(value, int):
        if value < 0:
            raise CborError("negative integers are not sent")
        return _head(0, value)
    if isinstance(value, (bytes, bytearray)):
        return _head(2, len(value)) + bytes(value)
    if isinstance(value, str):
        data = value.encode()
        return _head(3, len(data)) + data
    if isinstance(value, (list, tuple)):
        return _head(4, len(value)) + b"".join(encode(item) for item in value)
    if isinstance(value, dict):
        return _head(5, len(value)) + b"".join(encode(k) + encode(v) for k, v in value.items())
    raise CborError("cannot encode %s" % type(value).__name__)


def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | info]) + n.to_bytes(size, "big")
    raise CborError("integer too large")


def decode(data: bytes):
    value, end = _decode(data, 0, 0)
    if end != len(data):
        raise CborError("trailing bytes")
    return value


def _decode(data: bytes, i: int, depth: int):
    if depth > MAX_DEPTH:
        raise CborError("nested too deeply")
    if i >= len(data):
        raise CborError("truncated")
    major, info = data[i] >> 5, data[i] & 31
    i += 1
    if info == 31 and major in (4, 5):  # indefinite length: items up to the break byte 0xFF
        items = []
        while True:
            if i >= len(data):
                raise CborError("truncated")
            if data[i] == 0xFF:
                i += 1
                break
            item, i = _decode(data, i, depth + 1)
            items.append(item)
        if major == 4:
            return items, i
        if len(items) % 2 or not all(isinstance(k, (str, int, bytes)) for k in items[::2]):
            raise CborError("bad indefinite-length map")
        return dict(zip(items[::2], items[1::2])), i
    if info < 24:
        n = info
    elif info <= 27:
        size = 1 << (info - 24)
        if i + size > len(data):
            raise CborError("truncated")
        n = int.from_bytes(data[i : i + size], "big")
        i += size
    else:
        raise CborError("indefinite-length strings, stray breaks and reserved values are not supported")
    if major == 0:
        return n, i
    if major in (2, 3):
        if i + n > len(data):
            raise CborError("truncated string")
        raw = data[i : i + n]
        return (bytes(raw) if major == 2 else raw.decode()), i + n
    if major == 4:
        if n > len(data):
            raise CborError("array longer than the input")
        items = []
        for _ in range(n):
            item, i = _decode(data, i, depth + 1)
            items.append(item)
        return items, i
    if major == 5:
        if n > len(data):
            raise CborError("map longer than the input")
        result = {}
        for _ in range(n):
            key, i = _decode(data, i, depth + 1)
            if not isinstance(key, (str, int, bytes)):
                raise CborError("unsupported map key")
            result[key], i = _decode(data, i, depth + 1)
        return result, i
    if major == 6:  # a tag, such as 55799 (self-described CBOR): the value is what matters
        return _decode(data, i, depth + 1)
    if major == 7 and info in (20, 21, 22):
        return {20: False, 21: True, 22: None}[info], i
    raise CborError("unsupported CBOR item (major %d)" % major)
