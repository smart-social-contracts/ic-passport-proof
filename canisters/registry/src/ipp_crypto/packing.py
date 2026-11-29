"""Byte strings as field elements, the way the circuits pack them."""


def pad(data, size):
    """`data` followed by zero bytes up to `size`: how a circuit holds a variable-length value."""
    if len(data) > size:
        raise ValueError("%d bytes do not fit in %d" % (len(data), size))
    return bytes(data) + bytes(size - len(data))


def pack_be_31(data):
    """Split bytes into big-endian 31-byte integers, returned last chunk first.

    Mirrors `pack_be_bytes_into_fields::<N, (N + 30) / 31, 31>` of the reused ZKPassport `utils` library: when the
    length is not a multiple of 31 it is the *first* chunk that is short, and the list is in reverse order.
    """
    if not data:
        raise ValueError("nothing to pack")
    count = (len(data) + 30) // 31
    first = len(data) - (count - 1) * 31
    chunks = [data[:first]] + [data[first + 31 * i : first + 31 * (i + 1)] for i in range(count - 1)]
    return [int.from_bytes(chunk, "big") for chunk in reversed(chunks)]


def field31(digest):
    """The first 31 bytes of a 32-byte hash as a big-endian integer; always below the field modulus."""
    if len(digest) != 32:
        raise ValueError("expected a 32-byte hash")
    return int.from_bytes(digest[:31], "big")


def lp(data):
    """Length-prefixed bytes: u32be(len(data)) || data."""
    return len(data).to_bytes(4, "big") + bytes(data)
