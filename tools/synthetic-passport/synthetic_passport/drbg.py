"""A deterministic byte source, so that the same profile always yields the same keys and documents."""
import hashlib


class Drbg:
    """SHAKE-256 of a label and a counter. Not for real keys: the label is public."""

    def __init__(self, label):
        self._label = label.encode("utf-8")
        self._counter = 0

    def bytes(self, size):
        block = hashlib.shake_256(self._label + b"/" + str(self._counter).encode("ascii")).digest(size)
        self._counter += 1
        return block

    def integer(self, bits):
        """A uniform integer of at most `bits` bits."""
        return int.from_bytes(self.bytes((bits + 7) // 8), "big") >> (-bits % 8)
