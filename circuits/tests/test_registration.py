"""The registration circuits, executed with nargo on the synthetic passports: what they output and refuse."""
import pytest

import noir
from ipp_crypto import document
from synthetic_passport import circuit_inputs, ec
from synthetic_passport.passport import Passport
from synthetic_passport.profiles import Profile

PROFILES = ["rsa_aa", "ecdsa_noaa"]


def flipped(data, index):
    """`data` with one bit of byte `index` changed."""
    return data[:index] + bytes([data[index] ^ 1]) + data[index + 1 :]


@pytest.mark.parametrize("profile", PROFILES)
def test_the_three_proofs_chain_to_the_leaf(scenario, profile):
    (dsc_id, dsc), (sod_id, sod), (dg_id, dg) = scenario.registration(profile)
    assert noir.execute(dsc_id, dsc) == [sod["comm_1"]]
    assert noir.execute(sod_id, sod) == [dg["comm_2"]]
    assert noir.execute(dg_id, dg) == [scenario.leaf(profile)]


def test_a_csca_outside_the_trust_anchors_is_refused(scenario):
    circuit_id, inputs = scenario.registration("rsa_aa")[0]
    inputs["csca_root"] += 1
    with pytest.raises(noir.CircuitRejected, match="The CSCA is not under the trust-anchor root"):
        noir.execute(circuit_id, inputs)


def test_a_csca_listed_for_another_state_is_refused(scenario):
    circuit_id, inputs = scenario.registration("ecdsa_noaa")[0]
    inputs["country"] = "FRA"
    with pytest.raises(noir.CircuitRejected, match="The CSCA is not under the trust-anchor root"):
        noir.execute(circuit_id, inputs)


def test_a_csca_with_another_public_exponent_is_refused(scenario):
    # The trust-anchor leaf holds a CSCA's modulus, not its exponent. While the exponent was an input, this
    # certificate registered under e = 7 with the leaf of the same modulus; now the circuit computes with 65537.
    holder = scenario.passports["rsa_aa"].profile.holder
    name = "CSCA with e = 7"
    profile = Profile(name, name, ("rsa", 4096), "sha256", ("ec", ec.P256), "sha256", None, holder, csca_exponent=7)
    passport = Passport(profile)
    csca = passport.csca_key
    opened = pow(int.from_bytes(passport.dsc.signature, "big"), 7, csca.n).to_bytes(512, "big")
    assert csca.e == 7 and opened.startswith(b"\x00\x01\xff"), "the certificate is validly signed under e = 7"

    inputs = circuit_inputs.reg_dsc(passport, [circuit_inputs.csca_leaf(passport)], 0, 1)
    assert "exponent" not in inputs
    with pytest.raises(noir.CircuitRejected, match="Failed constraint"):
        noir.execute("reg_dsc_rsa4096_sha256", inputs)


@pytest.mark.parametrize("profile, message", [("rsa_aa", "Failed constraint"), ("ecdsa_noaa", "ECDSA signature")])
def test_a_changed_dsc_certificate_is_refused(scenario, profile, message):
    circuit_id, inputs = scenario.registration(profile)[0]
    inputs["tbs_certificate"] = flipped(inputs["tbs_certificate"], 40)
    with pytest.raises(noir.CircuitRejected, match=message):
        noir.execute(circuit_id, inputs)


@pytest.mark.parametrize("profile", PROFILES)
def test_a_dsc_that_is_not_the_one_of_comm_1_is_refused(scenario, profile):
    circuit_id, inputs = scenario.registration(profile)[1]
    inputs["comm_1"] += 1
    with pytest.raises(noir.CircuitRejected, match="Commitment from 1st subproof"):
        noir.execute(circuit_id, inputs)


@pytest.mark.parametrize("profile, message", [("rsa_aa", "Failed constraint"), ("ecdsa_noaa", "ECDSA signature")])
def test_changed_signed_attributes_are_refused(scenario, profile, message):
    circuit_id, inputs = scenario.registration(profile)[1]
    inputs["signed_attributes"] = flipped(inputs["signed_attributes"], 60)
    with pytest.raises(noir.CircuitRejected, match=message):
        noir.execute(circuit_id, inputs)


def test_the_other_form_of_an_ecdsa_signature_is_refused(scenario):
    # (r, n - s) verifies as well; accepting it would give the document a second private nullifier
    circuit_id, inputs = scenario.registration("ecdsa_noaa")[1]
    r, s = inputs["sod_signature"][:32], int.from_bytes(inputs["sod_signature"][32:], "big")
    inputs["sod_signature"] = r + (ec.P256.n - s).to_bytes(32, "big")
    with pytest.raises(noir.CircuitRejected, match="not in canonical form"):
        noir.execute(circuit_id, inputs)


def with_comm_2(scenario, profile, inputs):
    """`inputs` of reg_dg with comm_2 recomputed, as a prover who also redid reg_sod with them would have it."""
    passport = scenario.passports[profile]
    inputs["comm_2"] = document.comm_2(
        inputs["salt_2"],
        "UTO",
        passport.signed_attributes,
        inputs["dg1"].rstrip(b"\0"),
        passport.e_content,
        inputs["private_nullifier"],
    )
    return inputs


def test_inputs_other_than_those_of_comm_2_are_refused(scenario):
    circuit_id, inputs = scenario.registration("rsa_aa")[2]
    inputs["private_nullifier"] += 1
    with pytest.raises(noir.CircuitRejected, match="not the ones committed to in comm_2"):
        noir.execute(circuit_id, inputs)


def test_another_dg1_than_the_sod_lists_is_refused(scenario):
    circuit_id, inputs = scenario.registration("ecdsa_noaa")[2]
    inputs["dg1"] = inputs["dg1"].replace(b"SPECIMEN", b"IMPOSTOR")
    with pytest.raises(noir.CircuitRejected, match="DG1 is not the file the SOD lists"):
        noir.execute(circuit_id, with_comm_2(scenario, "ecdsa_noaa", inputs))


def test_a_document_with_dg15_cannot_register_without_it(scenario):
    circuit_id, inputs = scenario.registration("rsa_aa")[2]
    inputs["dg15"], inputs["dg15_len"] = bytes(document.DG15_SIZE), 0
    with pytest.raises(noir.CircuitRejected, match="The SOD lists DG15"):
        noir.execute(circuit_id, inputs)


def test_another_dg15_than_the_sod_lists_is_refused(scenario):
    circuit_id, inputs = scenario.registration("rsa_aa")[2]
    inputs["dg15"] = flipped(inputs["dg15"], 100)
    with pytest.raises(noir.CircuitRejected, match="DG15 is not the file the SOD lists"):
        noir.execute(circuit_id, inputs)


def test_a_document_without_dg15_cannot_register_one(scenario):
    circuit_id, inputs = scenario.registration("ecdsa_noaa")[2]
    dg15 = scenario.passports["rsa_aa"].files[15]
    inputs["dg15"], inputs["dg15_len"] = document.pad(dg15, document.DG15_SIZE), len(dg15)
    with pytest.raises(noir.CircuitRejected, match="The SOD lists no DG15"):
        noir.execute(circuit_id, inputs)


def test_circuit_ids_follow_the_profile(scenario):
    assert circuit_inputs.registration_circuits(scenario.passports["rsa_aa"].profile) == (
        "reg_dsc_rsa4096_sha256",
        "reg_sod_rsa2048_sha256",
        "reg_dg_sha256",
    )
    assert circuit_inputs.registration_circuits(scenario.passports["ecdsa_noaa"].profile) == (
        "reg_dsc_p384_sha384",
        "reg_sod_p256_sha256",
        "reg_dg_sha256",
    )
