"""The parts of circuit_inputs that need no circuit; circuits/tests runs the inputs through the circuits."""
from ipp_crypto import document, merkle
from synthetic_passport import circuit_inputs, der, ec


def test_ecdsa_signature_is_r_and_the_lower_s():
    low, high = 5, ec.P256.n - 5
    for s in (low, high):
        signature = circuit_inputs.ecdsa_signature(der.sequence(der.integer(7), der.integer(s)), ec.P256)
        assert signature == (7).to_bytes(32, "big") + low.to_bytes(32, "big")


def test_redc_param_is_the_barrett_quotient():
    modulus = (1 << 2047) + 12345
    redc = int.from_bytes(circuit_inputs._redc_param(modulus, 256), "big")
    assert redc == (1 << 4102) // modulus
    assert len(circuit_inputs._redc_param(modulus, 256)) == 257


def test_leaf_commits_to_dg15_only_when_there_is_one(passport):
    leaf = circuit_inputs.leaf(passport, 99)
    secret = circuit_inputs.private_nullifier(passport)
    assert leaf == document.document_leaf(99, passport.files[1], secret, passport.files.get(15))
    without_key = document.document_leaf(99, passport.files[1], secret, None)
    assert (leaf == without_key) == (passport.aa_key is None)


def test_request_inputs_place_the_document_in_the_tree(passport):
    leaves = [11, circuit_inputs.leaf(passport, 99), 22]
    inputs = circuit_inputs.request_noaa(passport, 99, leaves, 1, 5, bytes(range(32)), 20261129, 1, 0)
    assert inputs["tree_root"] == merkle.root_from_path(leaves[1], 1, inputs["leaf_path"])
    assert (inputs["binding_hi"], inputs["binding_lo"]) == (
        int.from_bytes(bytes(range(16)), "big"),
        int.from_bytes(bytes(range(16, 32)), "big"),
    )
    assert (inputs["dg15_hash"] == 0) == (passport.aa_key is None)


def test_active_authentication_inputs_shift_the_modulus_to_2048_bits(rsa_aa):
    leaves = [circuit_inputs.leaf(rsa_aa, 99)]
    binding = bytes(range(32))
    inputs = circuit_inputs.request_aa_rsa(rsa_aa, 99, leaves, 0, 5, binding, 20261129, 0, 0)
    shifted = rsa_aa.aa_key.n << 1024
    assert int.from_bytes(inputs["aa_redc_param"], "big") == (1 << 4102) // shifted
    assert inputs["aa_signature"][:128] == bytes(128)
    assert inputs["aa_signature"][128:] == rsa_aa.active_authentication(binding[:8])
