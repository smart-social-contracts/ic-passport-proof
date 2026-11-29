"""The documents outside circuits/fixtures, one per algorithm family: each registers through the circuits of its
algorithms, each family refuses what it must, and a sample is proven and checked with the verifier crate."""
import functools
import hashlib

import pytest

import noir
from ipp_crypto import csca, public_inputs, request
from scenario import FIXTURE_PROFILES, PROFILES, Scenario
from synthetic_passport import circuit_inputs

VARIANTS = sorted(set(PROFILES) - set(FIXTURE_PROFILES))

# Proven end to end, one document per family: PSS; SHA-1 throughout; a CSCA with exponent 3; brainpool with
# explicit curve parameters; a 521-bit curve with SHA-512.
PROVEN = ["rsa_pss", "rsa_sha1", "rsa3072_e3_pss", "brainpool_aa", "p521"]


@functools.lru_cache(maxsize=None)
def registry(profile):
    """A registry that trusts the CSCA of `profile` alone."""
    return Scenario([profile])


def registration(profile):
    return registry(profile).registration(profile)


@pytest.mark.parametrize("profile", VARIANTS)
def test_a_document_registers_through_the_circuits_of_its_algorithms(profile):
    (dsc_id, dsc), (sod_id, sod), (dg_id, dg) = registration(profile)
    assert noir.execute(dsc_id, dsc) == [sod["comm_1"]]
    assert noir.execute(sod_id, sod) == [dg["comm_2"]]
    assert noir.execute(dg_id, dg) == [registry(profile).leaf(profile)]


def test_every_registration_circuit_has_a_document():
    used = {circuit_id for profile in PROFILES for circuit_id in circuit_inputs.registration_circuits(PROFILES[profile])}
    assert used == {circuit_id for circuit_id in noir.circuit_ids() if circuit_id.startswith("reg_")}


@pytest.mark.parametrize("profile", PROVEN)
def test_a_registration_is_proven_and_verified(profile, tmp_path):
    proved = []
    for circuit_id, inputs in registration(profile):
        noir.execute(circuit_id, inputs)
        directory = tmp_path / circuit_id
        noir.prove(circuit_id, directory)
        key = noir.verification_key(circuit_id)
        assert noir.verifier_accepts(key, directory / "proof", directory / "public_inputs"), circuit_id
        proved.append(public_inputs.parse(circuit_id, (directory / "public_inputs").read_bytes()))
    dsc, sod, dg = proved
    assert dsc["csca_root"] == csca.csca_root(registry(profile).csca_leaves)
    assert dsc["comm_1"] == sod["comm_1"] and sod["comm_2"] == dg["comm_2"]
    assert dg["leaf"] == registry(profile).leaf(profile)


def test_a_brainpool_chip_answers_a_request_end_to_end(tmp_path):
    scenario = registry("brainpool_aa")
    binding = hashlib.sha256(b"a request binding").digest()
    scope_id = request.scope_id(b"\x01\x02", b"\x03\x04", "test scope")
    leaves = [scenario.leaf("brainpool_aa")]
    circuit_id, inputs = scenario.request("brainpool_aa", leaves, scope_id, binding, 20261129, request.MASK_AA_FRESH, 0)
    assert circuit_id == "request_aa_ecdsa_brainpoolp256r1"
    assert noir.execute(circuit_id, inputs)[2] == public_inputs.CHIP_AUTH_AA_FRESH
    noir.prove(circuit_id, tmp_path)
    assert noir.verifier_accepts(noir.verification_key(circuit_id), tmp_path / "proof", tmp_path / "public_inputs")


# What each family must refuse


def flipped(data, index):
    """`data` with one bit of byte `index` changed."""
    return data[:index] + bytes([data[index] ^ 1]) + data[index + 1 :]


@pytest.mark.parametrize("profile", ["rsa_pss", "rsa3072_e3_pss", "brainpool512"])
def test_a_changed_dsc_certificate_is_refused(profile):
    circuit_id, inputs = registration(profile)[0]
    inputs["tbs_certificate"] = flipped(inputs["tbs_certificate"], 40)
    with pytest.raises(noir.CircuitRejected):
        noir.execute(circuit_id, inputs)


@pytest.mark.parametrize("profile", ["rsa_pss", "rsa_sha1", "p521", "brainpool384"])
def test_changed_signed_attributes_are_refused(profile):
    circuit_id, inputs = registration(profile)[1]
    inputs["signed_attributes"] = flipped(inputs["signed_attributes"], 60)
    with pytest.raises(noir.CircuitRejected):
        noir.execute(circuit_id, inputs)


@pytest.mark.parametrize("step", [0, 1])
def test_a_pss_signature_has_one_salt_length(step):
    circuit_id, inputs = registration("rsa_pss")[step]
    inputs["pss_salt_len"] -= 1
    with pytest.raises(noir.CircuitRejected):
        noir.execute(circuit_id, inputs)


def test_a_csca_circuit_computes_with_its_own_exponent_only():
    # CSCA keys with the exponents 65537 and 3, both RSA-4096 with SHA-1: each fails in the other's circuit
    (id_65537, inputs_65537), (id_3, inputs_3) = registration("rsa_sha1")[0], registration("rsa4096_e3_sha1")[0]
    assert (id_65537, id_3) == ("reg_dsc_rsa4096_sha1", "reg_dsc_rsa4096_e3_sha1")
    with pytest.raises(noir.CircuitRejected, match="Failed constraint"):
        noir.execute(id_3, inputs_65537)
    with pytest.raises(noir.CircuitRejected, match="Failed constraint"):
        noir.execute(id_65537, inputs_3)


def test_the_exponent_of_a_document_signer_is_the_one_of_its_certificate():
    # Ireland's document signers have the exponent 3; the circuit reads it from the certificate
    circuit_id, inputs = registration("rsa_e3")[1]
    assert inputs["exponent"] == 3
    inputs["exponent"] = 65537
    with pytest.raises(noir.CircuitRejected, match="Exponent of DSC does not match"):
        noir.execute(circuit_id, inputs)


def test_a_document_signer_key_on_another_curve_is_refused():
    # brainpoolP256r1 and P-256 keys have the same size; the point is on one curve only
    _, inputs = registration("brainpool_aa")[1]
    with pytest.raises(noir.CircuitRejected):
        noir.execute("reg_sod_p256_sha256", inputs)


@pytest.mark.parametrize("profile", ["rsa_sha1", "p384", "p521"])
def test_the_circuit_of_another_hash_refuses_the_document(profile):
    circuit_id, inputs = registration(profile)[2]
    assert circuit_id != "reg_dg_sha256"
    with pytest.raises(noir.CircuitRejected):
        noir.execute("reg_dg_sha256", inputs)
