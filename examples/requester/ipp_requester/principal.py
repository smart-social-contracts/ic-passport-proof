"""IC principals: raw bytes, and the text form (CRC-32, base32, dashes every five characters)."""
import base64
import hashlib
import zlib


class Principal:
    def __init__(self, raw: bytes):
        if len(raw) > 29:
            raise ValueError("a principal has at most 29 bytes")
        self.raw = bytes(raw)

    @classmethod
    def from_text(cls, text: str) -> "Principal":
        compact = text.replace("-", "").upper()
        decoded = base64.b32decode(compact + "=" * (-len(compact) % 8))
        principal = cls(decoded[4:])
        if principal.to_text() != text:
            raise ValueError("not a valid principal: %s" % text)
        return principal

    @classmethod
    def self_authenticating(cls, der_public_key: bytes) -> "Principal":
        """The principal of a key: SHA-224 of its DER encoding, then the byte 0x02."""
        return cls(hashlib.sha224(der_public_key).digest() + b"\x02")

    def to_text(self) -> str:
        checked = zlib.crc32(self.raw).to_bytes(4, "big") + self.raw
        text = base64.b32encode(checked).decode().lower().rstrip("=")
        return "-".join(text[i : i + 5] for i in range(0, len(text), 5))

    def __eq__(self, other):
        return isinstance(other, Principal) and other.raw == self.raw

    def __hash__(self):
        return hash(self.raw)

    def __repr__(self):
        return "Principal(%s)" % self.to_text()

    __str__ = to_text
