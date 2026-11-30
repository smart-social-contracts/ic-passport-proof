"""Just enough DER to write the certificates, CMS structures and LDS files of a passport."""
import datetime


def length(size):
    if size < 0x80:
        return bytes([size])
    octets = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(octets)]) + octets


def tlv(tag, content):
    """A BER element; `tag` is its tag bytes as a number, one byte (0x30) or two (0x7F61)."""
    tag_bytes = tag.to_bytes(1 if tag < 0x100 else 2, "big")
    return tag_bytes + length(len(content)) + content


def sequence(*parts):
    return tlv(0x30, b"".join(parts))


def set_of(*parts):
    """SET OF: DER orders the elements by their encodings."""
    return tlv(0x31, b"".join(sorted(parts)))


def integer(value):
    if value < 0:
        raise ValueError("only non-negative integers are needed here")
    # one extra bit keeps the sign bit clear
    return tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def octet_string(content):
    return tlv(0x04, content)


def bit_string(content, unused_bits=0):
    return tlv(0x03, bytes([unused_bits]) + content)


def null():
    return b"\x05\x00"


def boolean(value):
    return tlv(0x01, b"\xff" if value else b"\x00")


def oid(dotted):
    arcs = [int(arc) for arc in dotted.split(".")]
    content = bytes([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        groups = [arc & 0x7F]
        while arc > 0x7F:
            arc >>= 7
            groups.append(0x80 | (arc & 0x7F))
        content += bytes(reversed(groups))
    return tlv(0x06, content)


def printable_string(text):
    return tlv(0x13, text.encode("ascii"))


def utf8_string(text):
    return tlv(0x0C, text.encode("utf-8"))


def time(moment):
    """A certificate date: UTCTime through 2049, GeneralizedTime after (RFC 5280, 4.1.2.5)."""
    if moment.year < 2050:
        return tlv(0x17, moment.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return tlv(0x18, moment.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def explicit(number, content):
    """[number] EXPLICIT: a constructed context tag around a complete element."""
    return tlv(0xA0 | number, content)


def implicit(number, element, constructed):
    """[number] IMPLICIT: the element with its own tag replaced."""
    tag = (0xA0 if constructed else 0x80) | number
    return bytes([tag]) + element[1:]


def utc(year, month, day):
    return datetime.datetime(year, month, day, tzinfo=datetime.timezone.utc)
