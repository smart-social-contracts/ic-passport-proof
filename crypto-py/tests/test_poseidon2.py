import pytest

from ipp_crypto.poseidon2 import FIELD_MODULUS, poseidon2_hash, poseidon2_permutation


def test_permutation_matches_noir(noir):
    assert poseidon2_permutation(noir["in"]["fields"][:4]) == noir["out"]["permutation"]


def test_permutation_matches_barretenberg_test_vector():
    # barretenberg, crypto/poseidon2/poseidon2.test.cpp
    assert poseidon2_permutation([0, 1, 2, 3]) == [
        0x01BD538C2EE014ED5141B29E9AE240BF8DB3FE5B9A38629A9647CF8D76C01737,
        0x239B62E7DB98AA3A2A8F6A0D2FA1709E7A35959AA6C7034814D9DAA90CBAC662,
        0x04CBB44C61D928ED06808456BF758CBF0C18D1E15A7B6DBC8245FA7515D5E3CB,
        0x2E11C5CFF2A22C64D01304B778D78F6998EFF1AB73163A35603F54794C30847A,
    ]


def test_permutation_of_the_largest_elements_matches_noir(noir):
    # the implementation reduces lazily, and its intermediate values are largest here
    assert poseidon2_permutation([FIELD_MODULUS - 1] * 4) == noir["out"]["permutation_of_largest"]


def test_hash_matches_noir_for_every_length(noir):
    fields = noir["in"]["fields"]
    expected = noir["out"]["hash_by_length"]
    assert len(expected) == len(fields) + 1
    for length, digest in enumerate(expected):
        assert poseidon2_hash(fields, length) == digest
        assert poseidon2_hash(fields[:length]) == digest


def test_hash_depends_on_the_length():
    assert poseidon2_hash([1, 2, 0]) != poseidon2_hash([1, 2])


@pytest.mark.parametrize("bad", [-1, FIELD_MODULUS, 1.0, True, "1"])
def test_non_field_inputs_are_rejected(bad):
    with pytest.raises(ValueError):
        poseidon2_hash([bad])
    with pytest.raises(ValueError):
        poseidon2_permutation([bad, 0, 0, 0])


def test_length_outside_the_inputs_is_rejected():
    with pytest.raises(ValueError):
        poseidon2_hash([1, 2], 3)
