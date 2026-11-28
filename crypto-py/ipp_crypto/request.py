"""Request identifiers of protocol section 3: scope_id, query_hash, binding, aa_challenge and the nullifier.

Principals and canister ids are their raw bytes, not their text form.
"""
import hashlib

from ipp_crypto.packing import field31, lp
from ipp_crypto.poseidon2 import check_field, poseidon2_hash

# Query mask bits (protocol section 4)
MASK_NATIONALITY = 1
MASK_AGE = 2
MASK_NOT_EXPIRED = 4
MASK_AA_FRESH = 8


def scope_id(registry_canister_id, requester_principal, scope):
    """A scope, namespaced by the registry and the requester, as a field element."""
    data = b"ipp/v1/scope" + lp(registry_canister_id) + lp(requester_principal) + lp(scope.encode("utf-8"))
    return field31(hashlib.sha256(data).digest())


def query_hash(mask, min_age):
    if not 0 <= mask < 16:
        raise ValueError("unknown mask bits")
    if not 0 <= min_age < 256:
        raise ValueError("min_age is one byte")
    return hashlib.sha256(b"ipp/v1/query" + bytes([mask, min_age])).digest()


def binding(registry_canister_id, request_id, nonce, scope, requester_principal, expires_at_ns, query):
    """The 32-byte binding of a request. `scope` is its scope_id and `query` its query_hash."""
    if len(nonce) != 32 or len(query) != 32:
        raise ValueError("nonce and query hash are 32 bytes")
    data = (
        b"ipp/v1/binding"
        + lp(registry_canister_id)
        + request_id.to_bytes(8, "big")
        + bytes(nonce)
        + check_field(scope).to_bytes(32, "big")
        + lp(requester_principal)
        + expires_at_ns.to_bytes(8, "big")
        + bytes(query)
    )
    return hashlib.sha256(data).digest()


def binding_words(binding_bytes):
    """(binding_hi, binding_lo): the binding as the two 128-bit public inputs of a request proof."""
    if len(binding_bytes) != 32:
        raise ValueError("a binding is 32 bytes")
    return int.from_bytes(binding_bytes[:16], "big"), int.from_bytes(binding_bytes[16:], "big")


def aa_challenge(binding_bytes):
    """The 8-byte Active Authentication challenge (RND.IFD) the chip signs for this request."""
    if len(binding_bytes) != 32:
        raise ValueError("a binding is 32 bytes")
    return bytes(binding_bytes[:8])


def nullifier(private_nullifier, scope):
    """One identifier per document and scope."""
    return poseidon2_hash([private_nullifier, scope])
