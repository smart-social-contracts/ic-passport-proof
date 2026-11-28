import hashlib

import pytest

from ipp_crypto import request

# One worked request. The literal results below are the cross-language vectors for other implementations.
REGISTRY = bytes.fromhex("00000000015000010101")  # a canister id, raw bytes
REQUESTER = bytes.fromhex("00000000015000020101")
SCOPE = "members/2026"
NONCE = bytes(range(32))
REQUEST_ID = 42
EXPIRES_AT_NS = 1795000000000000000
MASK = request.MASK_NATIONALITY | request.MASK_AGE | request.MASK_NOT_EXPIRED
MIN_AGE = 18

SCOPE_ID = 0x00D3CFBB52BEFDE00A05F17060FA6C7EE656EAC010C03BE32BA5FFDC6C769AFA
QUERY_HASH = bytes.fromhex("4d4e14d33568c18fb07e1a062e26a45f921de6ee9237ff97197fa66fd9e7ac61")
BINDING = bytes.fromhex("750de5552777822f4ff4bdc641c964fbc39dd27a7657298814f362248df2c3cd")


def u32(value):
    return value.to_bytes(4, "big")


def test_scope_id_follows_the_protocol_formula():
    data = (
        b"ipp/v1/scope" + u32(10) + REGISTRY + u32(10) + REQUESTER + u32(12) + SCOPE.encode()
    )
    assert request.scope_id(REGISTRY, REQUESTER, SCOPE) == int.from_bytes(hashlib.sha256(data).digest()[:31], "big")
    assert request.scope_id(REGISTRY, REQUESTER, SCOPE) == SCOPE_ID


def test_scope_is_namespaced_by_requester_and_registry():
    assert request.scope_id(REGISTRY, REGISTRY, SCOPE) != SCOPE_ID
    assert request.scope_id(REQUESTER, REQUESTER, SCOPE) != SCOPE_ID


def test_query_hash_follows_the_protocol_formula():
    assert request.query_hash(MASK, MIN_AGE) == hashlib.sha256(b"ipp/v1/query" + bytes([7, 18])).digest()
    assert request.query_hash(MASK, MIN_AGE) == QUERY_HASH


@pytest.mark.parametrize("mask, min_age", [(16, 0), (-1, 0), (1, 256), (1, -1)])
def test_query_hash_rejects_values_outside_the_protocol(mask, min_age):
    with pytest.raises(ValueError):
        request.query_hash(mask, min_age)


def test_binding_follows_the_protocol_formula():
    data = (
        b"ipp/v1/binding"
        + u32(10)
        + REGISTRY
        + REQUEST_ID.to_bytes(8, "big")
        + NONCE
        + SCOPE_ID.to_bytes(32, "big")
        + u32(10)
        + REQUESTER
        + EXPIRES_AT_NS.to_bytes(8, "big")
        + QUERY_HASH
    )
    result = request.binding(REGISTRY, REQUEST_ID, NONCE, SCOPE_ID, REQUESTER, EXPIRES_AT_NS, QUERY_HASH)
    assert result == hashlib.sha256(data).digest() == BINDING


def test_binding_changes_with_every_field():
    def with_change(**change):
        fields = dict(
            registry_canister_id=REGISTRY,
            request_id=REQUEST_ID,
            nonce=NONCE,
            scope=SCOPE_ID,
            requester_principal=REQUESTER,
            expires_at_ns=EXPIRES_AT_NS,
            query=QUERY_HASH,
        )
        fields.update(change)
        return request.binding(**fields)

    changed = [
        with_change(registry_canister_id=REQUESTER),
        with_change(request_id=43),
        with_change(nonce=bytes(32)),
        with_change(scope=SCOPE_ID + 1),
        with_change(requester_principal=REGISTRY),
        with_change(expires_at_ns=EXPIRES_AT_NS + 1),
        with_change(query=request.query_hash(MASK, 21)),
    ]
    assert len(set(changed + [BINDING])) == 8


def test_binding_words_and_challenge():
    assert request.binding_words(BINDING) == (0x750DE5552777822F4FF4BDC641C964FB, 0xC39DD27A7657298814F362248DF2C3CD)
    assert request.aa_challenge(BINDING) == bytes.fromhex("750de5552777822f")


def test_challenge_matches_the_circuit(noir):
    binding = noir["in"]["binding_hi"].to_bytes(16, "big") + bytes(16)
    assert request.binding_words(binding)[0] == noir["in"]["binding_hi"]
    assert request.aa_challenge(binding) == bytes(noir["out"]["aa_challenge"])


def test_nullifier_matches_the_circuit(noir):
    secret = noir["out"]["private_nullifier_rsa_2048"]
    assert request.nullifier(secret, noir["in"]["fields"][5]) == noir["out"]["nullifier"]


def test_wrong_sizes_are_rejected():
    with pytest.raises(ValueError):
        request.binding(REGISTRY, REQUEST_ID, NONCE[:31], SCOPE_ID, REQUESTER, EXPIRES_AT_NS, QUERY_HASH)
    with pytest.raises(ValueError):
        request.binding_words(BINDING[:31])
    with pytest.raises(ValueError):
        request.aa_challenge(BINDING + b"\0")
