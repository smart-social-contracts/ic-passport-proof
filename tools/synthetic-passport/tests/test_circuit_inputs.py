"""The parts of circuit_inputs that need no circuit; circuits/tests runs the inputs through the circuits."""
from ipp_crypto import document, merkle
from synthetic_passport import circuit_inputs, der, ec
from synthetic_passport.passport import Passport
from synthetic_passport.profiles import PROFILES


def test_ecdsa_signature_is_r_and_the_lower_s():
    low, high = 5, ec.P256.n - 5
    for s in (low, high):
        signature = circuit_inputs.ecdsa_signature(der.sequence(der.integer(7), der.integer(s)), ec.P256)
        assert signature == (7).to_bytes(32, "big") + low.to_bytes(32, "big")


def test_ecdsa_signature_reads_long_der_lengths():
    # two 66-byte integers make a SEQUENCE of more than 127 bytes
    r, s = (1 << 520) + 7, (1 << 519) + 9
    signature = circuit_inputs.ecdsa_signature(der.sequence(der.integer(r), der.integer(s)), ec.P521)
    assert signature == r.to_bytes(66, "big") + s.to_bytes(66, "big")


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
    assert circuit_inputs.request_aa_circuit(rsa_aa) == "request_aa_rsa"
    inputs = circuit_inputs.request_aa(rsa_aa, 99, leaves, 0, 5, binding, 20261129, 0, 0)
    shifted = rsa_aa.aa_key.n << 1024
    assert int.from_bytes(inputs["aa_redc_param"], "big") == (1 << 4102) // shifted
    assert inputs["aa_signature"][:128] == bytes(128)
    assert inputs["aa_signature"][128:] == rsa_aa.active_authentication(binding[:8])


def test_ecdsa_active_authentication_inputs_carry_the_lower_s():
    passport = Passport(PROFILES["brainpool_aa"])
    curve = passport.aa_key.curve
    assert circuit_inputs.request_aa_circuit(passport) == "request_aa_ecdsa_brainpoolp256r1"
    seen = set()
    for request_number in range(8):
        binding = bytes([request_number]) * 32
        inputs = circuit_inputs.request_aa(passport, 99, [circuit_inputs.leaf(passport, 99)], 0, 5, binding, 20261129, 0, 0)
        answer = passport.active_authentication(binding[:8])
        s = int.from_bytes(answer[32:], "big")
        assert inputs["aa_signature"] == answer[:32] + min(s, curve.n - s).to_bytes(32, "big")
        assert inputs["aa_hash_size"] == 32
        seen.add(s > curve.n // 2)
    # the chip answers with either form, so both were brought to the lower one
    assert seen == {True, False}


def test_registration_circuits_follow_the_profile():
    names = {name: circuit_inputs.registration_circuits(profile) for name, profile in PROFILES.items()}
    assert names["rsa_aa"] == ("reg_dsc_rsa4096_sha256", "reg_sod_rsa2048_sha256", "reg_dg_sha256")
    assert names["rsa_pss"] == ("reg_dsc_rsa4096_pss_sha256", "reg_sod_rsa2048_pss_sha256", "reg_dg_sha256")
    assert names["rsa_sha1"] == ("reg_dsc_rsa4096_sha1", "reg_sod_rsa2048_sha1", "reg_dg_sha1")
    assert names["brainpool512"] == (
        "reg_dsc_brainpoolp512r1_sha512",
        "reg_sod_brainpoolp512r1_sha512",
        "reg_dg_sha512",
    )
    assert names["p384"] == ("reg_dsc_p256_sha256", "reg_sod_p384_sha384", "reg_dg_sha384")
    # a document that hashes its data groups and its signed attributes differently: the data group hash comes first
    assert names["dg_sha1_sa_sha256"] == ("reg_dsc_p256_sha256", "reg_sod_p256_sha256", "reg_dg_sha1_sa_sha256")
    assert names["dg_sha256_sa_sha1"] == ("reg_dsc_p256_sha256", "reg_sod_rsa2048_sha1", "reg_dg_sha256_sa_sha1")
    assert names["dg_sha1_sa_sha512"] == ("reg_dsc_p256_sha256", "reg_sod_p521_sha512", "reg_dg_sha1_sa_sha512")
