"""Identifiers and public-input layout of protocol v1 (docs/design/protocol.md sections 3-6).

The identifiers and the public-input layouts come from ipp_crypto (the shared reference implementation); the
Poseidon2-based values from `crypto_api`. Constants and the registry's own input checks are here.
"""
import hashlib

from ipp_crypto import public_inputs as _public_inputs
from ipp_crypto import request as _request

# BN254 scalar field modulus.
R = 21888242871839275222246405745257275088548364400416034343698204186575808495617
assert R == _public_inputs.FIELD_MODULUS

MASK_NATIONALITY = 1
MASK_AGE = 2
MASK_NOT_EXPIRED = 4
MASK_REQUIRE_AA = 8
MASK_ALL = 15

CHIP_NONE_UNSUPPORTED = 0
CHIP_AA_FRESH = 1
CHIP_AA_SKIPPED = 2
CHIP_AUTH_NAMES = {0: "none_unsupported", 1: "aa_fresh", 2: "aa_skipped"}
# Takeover rank (section 8): aa_fresh > none_unsupported = aa_skipped.
CHIP_AUTH_RANK = {0: 1, 1: 2, 2: 1}


def sha256(b):
    return hashlib.sha256(b).digest()


def u32be(x):
    return x.to_bytes(4, "big")


def u64be(x):
    return x.to_bytes(8, "big")


def u256be(x):
    return x.to_bytes(32, "big")


def lp(b):
    return u32be(len(b)) + b


def _crc32(b):
    crc = 0xFFFFFFFF
    for byte in b:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0xEDB88320 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def principal_text(b):
    """The text form of a principal (raw bytes): crc32 || bytes in base32, lower case, groups of 5 joined by '-'.
    Written out because the canister's Python has no zlib or base64 (Basilisk stubs them)."""
    data = _crc32(b).to_bytes(4, "big") + b
    pad = -8 * len(data) % 5
    n = int.from_bytes(data, "big") << pad
    count = (8 * len(data) + pad) // 5
    s = "".join("abcdefghijklmnopqrstuvwxyz234567"[(n >> 5 * (count - 1 - i)) & 31] for i in range(count))
    return "-".join(s[i:i + 5] for i in range(0, len(s), 5))


def field31(h):
    """The first 31 bytes of a 32-byte hash as a big-endian integer (always < R)."""
    return int.from_bytes(h[:31], "big")


def scope_id(registry_id, requester, scope):
    """scope_id = field31(sha256("ipp/v1/scope" || lp(registry) || lp(requester) || lp(utf8(scope)))), an int."""
    return _request.scope_id(registry_id, requester, scope)


def query_hash(mask, min_age):
    return _request.query_hash(mask, min_age)


def binding(registry_id, request_id, nonce, scope_id_int, requester, expires_at_ns, query_hash_bytes):
    """The 32-byte request binding of section 3. Principals are raw bytes."""
    return _request.binding(registry_id, request_id, nonce, scope_id_int, requester, expires_at_ns, query_hash_bytes)


def binding_halves(b):
    """(binding_hi, binding_lo): the two 128-bit public inputs."""
    return _request.binding_words(b)


def aa_challenge(b):
    return _request.aa_challenge(b)


# ---- public inputs -------------------------------------------------------------------------------------------------
# Order and names from ipp_crypto (circuits/PUBLIC_INPUTS.md). Request circuits are request_<variant>
# (request_noaa, request_aa_rsa, ...); registration circuits reg_dsc_<alg>, reg_sod_<alg>, reg_dg_<hash>.
REQUEST_INPUTS = _public_inputs.LAYOUTS["request"]
REQUEST_PREFIX = "request_"
REGISTRATION_STEPS = (
    ("reg_dsc_", _public_inputs.LAYOUTS["reg_dsc"]),
    ("reg_sod_", _public_inputs.LAYOUTS["reg_sod"]),
    ("reg_dg_", _public_inputs.LAYOUTS["reg_dg"]),
)

MAX_PROOF_BYTES = 64 * 1024
MAX_CIRCUIT_ID = 64


def valid_circuit_id(cid):
    return (
        isinstance(cid, str)
        and 0 < len(cid) <= MAX_CIRCUIT_ID
        and all(c in "abcdefghijklmnopqrstuvwxyz0123456789_" for c in cid)
    )


def parse_words(blob):
    """32-byte big-endian words -> ints. Raises ValueError unless the length is a multiple of 32 and every word < R."""
    if len(blob) % 32:
        raise ValueError("public_inputs is not a sequence of 32-byte words")
    words = [int.from_bytes(blob[i:i + 32], "big") for i in range(0, len(blob), 32)]
    for i, w in enumerate(words):
        if w >= R:
            raise ValueError("public input %d is not a field element" % i)
    return words


def named_inputs(circuit_id, blob):
    """The public inputs of `circuit_id` by name. ValueError on a wrong length or a word that is not below R."""
    return _public_inputs.parse(circuit_id, blob)


def nationality_text(word):
    """The disclosed 3-letter code from its big-endian word, or None if it is not three capital letters (the
    circuits disclose Germany's "D<<" as "DEU", ipp_crypto.countries.state_from_mrz)."""
    if not 0 < word < 1 << 24:
        return None
    b = word.to_bytes(3, "big")
    if not all(65 <= c <= 90 for c in b):
        return None
    return b.decode("ascii")
