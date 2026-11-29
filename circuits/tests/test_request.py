"""The request circuits, executed with nargo on the synthetic passports: what they output and refuse."""
import hashlib

import pytest

import noir
from ipp_crypto import public_inputs, request
from synthetic_passport import circuit_inputs, ec
from synthetic_passport.passport import Passport
from synthetic_passport.profiles import Profile

SCOPE_ID = request.scope_id(b"\x01\x02", b"\x03\x04", "test scope")
BINDING = hashlib.sha256(b"a request binding").digest()
TODAY = 20261129
UTO = int.from_bytes(b"UTO", "big")
EVERYTHING_BUT_AA = request.MASK_NATIONALITY | request.MASK_AGE | request.MASK_NOT_EXPIRED


def answer(scenario, profile, mask=0, min_age=0, current_date=TODAY, with_aa=None, change=None):
    """Execute the request circuit for `profile` in a tree that holds both documents; `change` edits the inputs."""
    leaves = [scenario.leaf("ecdsa_noaa"), scenario.leaf("rsa_aa")]
    circuit_id, inputs = scenario.request(profile, leaves, SCOPE_ID, BINDING, current_date, mask, min_age, with_aa)
    if change:
        change(inputs)
    return noir.execute(circuit_id, inputs)


def nullifier(scenario, profile):
    return request.nullifier(circuit_inputs.private_nullifier(scenario.passports[profile]), SCOPE_ID)


def test_a_document_without_dg15_answers_as_none_unsupported(scenario):
    outputs = answer(scenario, "ecdsa_noaa", EVERYTHING_BUT_AA, 18)
    assert outputs == [nullifier(scenario, "ecdsa_noaa"), UTO, public_inputs.CHIP_AUTH_NONE_UNSUPPORTED]


def test_nothing_is_disclosed_unless_asked(scenario):
    assert answer(scenario, "ecdsa_noaa")[1] == 0


def test_a_document_with_dg15_answers_as_aa_fresh(scenario):
    outputs = answer(scenario, "rsa_aa", EVERYTHING_BUT_AA | request.MASK_AA_FRESH, 18)
    assert outputs == [nullifier(scenario, "rsa_aa"), UTO, public_inputs.CHIP_AUTH_AA_FRESH]


def test_without_the_signature_a_document_with_dg15_is_aa_skipped(scenario):
    outputs = answer(scenario, "rsa_aa", with_aa=False)
    assert outputs == [nullifier(scenario, "rsa_aa"), 0, public_inputs.CHIP_AUTH_AA_SKIPPED]


def test_a_document_with_dg15_cannot_claim_to_have_none(scenario):
    def hide_the_key(inputs):
        inputs["dg15_hash"] = 0

    with pytest.raises(noir.CircuitRejected, match="The document is not in the tree"):
        answer(scenario, "rsa_aa", with_aa=False, change=hide_the_key)


def test_a_query_for_aa_fresh_is_not_answered_without_the_signature(scenario):
    with pytest.raises(noir.CircuitRejected, match="The query requires Active Authentication"):
        answer(scenario, "rsa_aa", request.MASK_AA_FRESH, with_aa=False)
    with pytest.raises(noir.CircuitRejected, match="The query requires Active Authentication"):
        answer(scenario, "ecdsa_noaa", request.MASK_AA_FRESH)


def test_a_signature_over_another_challenge_is_refused(scenario):
    other = scenario.passports["rsa_aa"].active_authentication(bytes(8))

    def sign_another_challenge(inputs):
        inputs["aa_signature"] = other.rjust(256, b"\0")

    with pytest.raises(noir.CircuitRejected, match="The chip did not sign this challenge"):
        answer(scenario, "rsa_aa", change=sign_another_challenge)


def test_a_signature_does_not_carry_over_to_another_binding(scenario):
    def rebind(inputs):
        inputs["binding_hi"] ^= 1 << 127

    with pytest.raises(noir.CircuitRejected, match="The chip did not sign this challenge"):
        answer(scenario, "rsa_aa", change=rebind)


def test_a_document_outside_the_tree_is_refused(scenario):
    def another_tree(inputs):
        inputs["tree_root"] += 1

    with pytest.raises(noir.CircuitRejected, match="The document is not in the tree"):
        answer(scenario, "ecdsa_noaa", change=another_tree)


def test_age_and_expiry_are_asserted(scenario):
    # ecdsa_noaa: born 15 June 1985, expires 15 June 2033
    assert answer(scenario, "ecdsa_noaa", request.MASK_AGE, 41)
    with pytest.raises(noir.CircuitRejected, match="Younger than the query requires"):
        answer(scenario, "ecdsa_noaa", request.MASK_AGE, 42)
    assert answer(scenario, "ecdsa_noaa", request.MASK_NOT_EXPIRED, current_date=20330615)
    with pytest.raises(noir.CircuitRejected, match="The document has expired"):
        answer(scenario, "ecdsa_noaa", request.MASK_NOT_EXPIRED, current_date=20330616)


@pytest.fixture(scope="module")
def variant(scenario):
    """Answers a request with a document that has another Active Authentication key: (bits, hash, e, trailer)."""
    holder = scenario.passports["rsa_aa"].profile.holder

    def run(bits, hash_name, exponent, implicit_trailer, change=None):
        name = "variant %d %s %d %s" % (bits, hash_name, exponent, implicit_trailer)
        aa = (("rsa", bits), hash_name, exponent, implicit_trailer)
        # the request circuits never see the certificates, so the quickest keys to generate will do
        passport = Passport(Profile(name, name, ("ec", ec.P256), "sha256", ("ec", ec.P256), "sha256", aa, holder))
        leaf_salt = 12345
        leaves = [circuit_inputs.leaf(passport, leaf_salt)]
        inputs = circuit_inputs.request_aa_rsa(passport, leaf_salt, leaves, 0, SCOPE_ID, BINDING, TODAY, 0, 0)
        if change:
            change(inputs, passport)
        return noir.execute("request_aa_rsa", inputs)

    return run


@pytest.mark.parametrize(
    "bits, hash_name, exponent, implicit_trailer",
    [
        (1024, "sha1", 65537, False),  # trailer 33CC
        (1024, "sha256", 3, False),  # trailer 34CC, e = 3
        (1536, "sha1", 65537, True),  # the most common key size, trailer BC
        (1536, "sha256", 65537, False),
        (2048, "sha1", 3, True),
        (2048, "sha256", 65537, False),
    ],
)
def test_active_authentication_variants(variant, bits, hash_name, exponent, implicit_trailer):
    assert variant(bits, hash_name, exponent, implicit_trailer)[2] == public_inputs.CHIP_AUTH_AA_FRESH


def test_the_smaller_of_the_two_signature_forms_is_accepted(variant):
    # ISO 9796-2 lets a chip send n - s instead of s
    def send_the_other_form(inputs, passport):
        s = int.from_bytes(inputs["aa_signature"], "big")
        inputs["aa_signature"] = (passport.aa_key.n - s).to_bytes(256, "big")

    assert variant(1536, "sha1", 65537, True, send_the_other_form)[2] == public_inputs.CHIP_AUTH_AA_FRESH


def test_an_unsupported_hash_is_refused(variant):
    with pytest.raises(noir.CircuitRejected, match="Unsupported Active Authentication hash"):
        variant(2048, "sha384", 65537, False)


def test_a_signature_by_another_key_is_refused(variant, scenario):
    def use_another_chip(inputs, passport):
        other = scenario.passports["rsa_aa"].active_authentication(request.aa_challenge(BINDING))
        inputs["aa_signature"] = other.rjust(256, b"\0")

    with pytest.raises(noir.CircuitRejected):
        variant(1024, "sha1", 65537, True, use_another_chip)
