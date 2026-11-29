"""The request circuits, executed with nargo on the synthetic passports: what they output and refuse."""
import hashlib

import pytest

import noir
from ipp_crypto import public_inputs, request
from synthetic_passport import circuit_inputs, ec
from synthetic_passport.passport import Passport
from synthetic_passport.profiles import ActiveAuthentication, Profile

SCOPE_ID = request.scope_id(b"\x01\x02", b"\x03\x04", "test scope")
BINDING = hashlib.sha256(b"a request binding").digest()
TODAY = 20261129
UTO = int.from_bytes(b"UTO", "big")
EVERYTHING_BUT_AA = request.MASK_NATIONALITY | request.MASK_AGE | request.MASK_NOT_EXPIRED


def answer(scenario, profile, mask=0, min_age=0, current_date=TODAY, with_aa=None, change=None):
    """Execute the request circuit for `profile` in a tree that holds every document; `change` edits the inputs."""
    leaves = [scenario.leaf(name) for name in sorted(scenario.passports)]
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
def answer_with_key(scenario):
    """Answers a request with a document that has the Active Authentication key `aa`, alone in the tree."""
    holder = scenario.passports["rsa_aa"].profile.holder

    def run(name, aa, change=None, circuit_id=None):
        # the request circuits never see the certificates, so the quickest keys to generate will do
        passport = Passport(Profile(name, name, ("ec", ec.P256), "sha256", ("ec", ec.P256), "sha256", aa, holder))
        leaf_salt = 12345
        leaves = [circuit_inputs.leaf(passport, leaf_salt)]
        inputs = circuit_inputs.request_aa(passport, leaf_salt, leaves, 0, SCOPE_ID, BINDING, TODAY, 0, 0)
        if change:
            change(inputs, passport)
        return noir.execute(circuit_id or circuit_inputs.request_aa_circuit(passport), inputs)

    return run


@pytest.fixture(scope="module")
def variant(answer_with_key):
    """Answers with an RSA key of `bits` bits that signs with `hash_name`, exponent and trailer as given."""

    def run(bits, hash_name, exponent, implicit_trailer, change=None):
        name = "variant %d %s %d %s" % (bits, hash_name, exponent, implicit_trailer)
        return answer_with_key(name, ActiveAuthentication(("rsa", bits), hash_name, exponent, implicit_trailer), change)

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


# Active Authentication with ECDSA


def other_form(signature, curve):
    """(r, n - s) for the signature (r, s): as valid, and what a chip answers half of the time."""
    size = curve.size
    return signature[:size] + (curve.n - int.from_bytes(signature[size:], "big")).to_bytes(size, "big")


def test_an_ecdsa_key_answers_as_aa_fresh(scenario):
    outputs = answer(scenario, "ecdsa_aa", EVERYTHING_BUT_AA | request.MASK_AA_FRESH, 18)
    assert outputs == [nullifier(scenario, "ecdsa_aa"), UTO, public_inputs.CHIP_AUTH_AA_FRESH]
    assert answer(scenario, "ecdsa_aa", with_aa=False)[2] == public_inputs.CHIP_AUTH_AA_SKIPPED


def test_an_ecdsa_signature_over_another_challenge_is_refused(scenario):
    passport = scenario.passports["ecdsa_aa"]
    other = passport.active_authentication(bytes(8))

    def sign_another_challenge(inputs):
        r, s = int.from_bytes(other[:32], "big"), int.from_bytes(other[32:], "big")
        inputs["aa_signature"] = circuit_inputs._lower_s(r, s, ec.P256)

    with pytest.raises(noir.CircuitRejected, match="The chip did not sign this challenge"):
        answer(scenario, "ecdsa_aa", change=sign_another_challenge)


def test_an_ecdsa_signature_does_not_carry_over_to_another_binding(scenario):
    def rebind(inputs):
        inputs["binding_hi"] ^= 1 << 127

    with pytest.raises(noir.CircuitRejected, match="The chip did not sign this challenge"):
        answer(scenario, "ecdsa_aa", change=rebind)


def test_an_ecdsa_signature_with_the_higher_s_is_refused(scenario):
    # The circuit takes one form of a signature; the phone brings the chip's answer to it (circuit_inputs).
    def send_the_other_form(inputs):
        inputs["aa_signature"] = other_form(inputs["aa_signature"], ec.P256)

    with pytest.raises(noir.CircuitRejected, match="not in canonical form"):
        answer(scenario, "ecdsa_aa", change=send_the_other_form)


def test_an_ecdsa_signature_under_another_hash_is_refused(scenario):
    def claim_sha1(inputs):
        inputs["aa_hash_size"] = 20

    with pytest.raises(noir.CircuitRejected, match="The chip did not sign this challenge"):
        answer(scenario, "ecdsa_aa", change=claim_sha1)


@pytest.mark.parametrize(
    "curve, hash_name, explicit",
    [
        (ec.P256, "sha1", False),  # against ICAO 9303, but chips do it
        (ec.P256, "sha256", True),
        (ec.BRAINPOOL_P256R1, "sha1", True),
        (ec.BRAINPOOL_P256R1, "sha256", False),
    ],
)
def test_ecdsa_active_authentication_variants(answer_with_key, curve, hash_name, explicit):
    name = "variant %s %s %s" % (curve.name, hash_name, explicit)
    aa = ActiveAuthentication(("ec-explicit" if explicit else "ec", curve), hash_name)
    assert answer_with_key(name, aa)[2] == public_inputs.CHIP_AUTH_AA_FRESH


def test_an_ecdsa_key_that_signs_with_another_hash_is_refused(answer_with_key):
    # The circuits take SHA-1 and SHA-256; such a document can still answer as aa_skipped
    with pytest.raises(noir.CircuitRejected, match="Unsupported Active Authentication hash"):
        answer_with_key("variant P-256 sha224", ActiveAuthentication(("ec", ec.P256), "sha224"))


def test_an_ecdsa_signature_by_another_key_is_refused(answer_with_key, scenario):
    def use_another_chip(inputs, passport):
        other = scenario.passports["ecdsa_aa"].active_authentication(request.aa_challenge(BINDING))
        r, s = int.from_bytes(other[:32], "big"), int.from_bytes(other[32:], "big")
        inputs["aa_signature"] = circuit_inputs._lower_s(r, s, ec.P256)

    with pytest.raises(noir.CircuitRejected, match="The chip did not sign this challenge"):
        answer_with_key("another p256 key", ActiveAuthentication(("ec", ec.P256), "sha256"), use_another_chip)


def test_a_key_on_another_curve_does_not_pass(answer_with_key):
    # The circuits do not read the curve that DG15 names: a point of another curve is not on their own.
    aa = ActiveAuthentication(("ec", ec.BRAINPOOL_P256R1), "sha256")
    with pytest.raises(noir.CircuitRejected):
        answer_with_key("a brainpool key in the P-256 circuit", aa, circuit_id="request_aa_ecdsa_p256")


def test_an_rsa_key_is_refused_by_the_ecdsa_circuit(scenario):
    def as_an_ecdsa_request(inputs):
        del inputs["aa_redc_param"]
        inputs["aa_signature"], inputs["aa_hash_size"] = bytes(64), 32

    leaves = [scenario.leaf("rsa_aa")]
    _, inputs = scenario.request("rsa_aa", leaves, SCOPE_ID, BINDING, TODAY, 0, 0)
    as_an_ecdsa_request(inputs)
    with pytest.raises(noir.CircuitRejected, match="The DG15 key is not an EC key"):
        noir.execute("request_aa_ecdsa_p256", inputs)
