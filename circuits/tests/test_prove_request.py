"""End to end: scripts/prove-request answers a fresh request, and the canister's verifier crate accepts it."""
import json
import os
import pathlib
import subprocess

import pytest

import noir
from ipp_crypto import merkle, public_inputs, request

SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "scripts"
REGISTRY = bytes.fromhex("00000000015000010101")
REQUESTER = bytes.fromhex("00000000015000020101")
NOW_NS = 1795910400 * 10**9  # 29 November 2026, 00:00 UTC


def a_request(scenario, profile, mask, min_age):
    """A request as a registry whose document tree holds only `profile` would describe it."""
    nonce = os.urandom(32)
    scope_id = request.scope_id(REGISTRY, REQUESTER, "tests")
    expires_at_ns = NOW_NS + 300 * 10**9
    binding = request.binding(
        REGISTRY, 7, nonce, scope_id, REQUESTER, expires_at_ns, request.query_hash(mask, min_age)
    )
    leaves = [scenario.leaf(profile)]
    return {
        "request_id": 7,
        "registry": REGISTRY.hex(),
        "requester": REQUESTER.hex(),
        "scope": "tests",
        "mask": mask,
        "min_age": min_age,
        "expires_at_ns": expires_at_ns,
        "nonce": nonce.hex(),
        "scope_id": "%064x" % scope_id,
        "binding": binding.hex(),
        "aa_challenge": request.aa_challenge(binding).hex(),
        "tree_root": "%064x" % merkle.root(leaves, merkle.DOCUMENT_TREE_DEPTH),
        "now_ns": NOW_NS,
        "leaves": ["%064x" % leaf for leaf in leaves],
    }


def prove_request(asked, *arguments):
    return subprocess.run(
        [str(SCRIPTS / "prove-request"), *arguments], input=json.dumps(asked), capture_output=True, text=True
    )


def verifier_accepts(answer, directory):
    """Whether the verifier crate (circuits/verifier-check) accepts the answer of prove-request."""
    (directory / "proof").write_bytes(bytes.fromhex(answer["proof"]))
    (directory / "public_inputs").write_bytes(bytes.fromhex(answer["public_inputs"]))
    manifest = str(noir.CIRCUITS / "verifier-check" / "Cargo.toml")
    command = ["cargo", "run", "--quiet", "--release", "--locked", "--manifest-path", manifest, "--"]
    command += [str(noir.verification_key(answer["circuit_id"])), str(directory / "proof"), str(directory / "public_inputs")]
    return subprocess.run(command, capture_output=True).returncode == 0


@pytest.mark.parametrize(
    "profile, arguments, mask, circuit_id, chip_auth",
    [
        ("rsa_aa", [], 15, "request_aa_rsa", public_inputs.CHIP_AUTH_AA_FRESH),
        ("rsa_aa", ["noaa"], 7, "request_noaa", public_inputs.CHIP_AUTH_AA_SKIPPED),
        ("ecdsa_noaa", [], 7, "request_noaa", public_inputs.CHIP_AUTH_NONE_UNSUPPORTED),
    ],
)
def test_a_fresh_request_is_answered_and_verifies(scenario, tmp_path, profile, arguments, mask, circuit_id, chip_auth):
    asked = a_request(scenario, profile, mask, 18)
    done = prove_request(asked, profile, *arguments)
    assert done.returncode == 0, done.stderr
    answer = json.loads(done.stdout)
    assert answer["circuit_id"] == circuit_id
    assert verifier_accepts(answer, tmp_path)

    proved = public_inputs.parse(circuit_id, bytes.fromhex(answer["public_inputs"]))
    binding_hi, binding_lo = request.binding_words(bytes.fromhex(asked["binding"]))
    assert proved["tree_root"] == int(asked["tree_root"], 16)
    assert (proved["scope_id"], proved["binding_hi"], proved["binding_lo"]) == (
        int(asked["scope_id"], 16),
        binding_hi,
        binding_lo,
    )
    assert (proved["current_date"], proved["mask"], proved["min_age"]) == (20261129, mask, 18)
    assert public_inputs.nationality_text(proved["nationality"]) == "UTO"
    assert proved["chip_auth"] == chip_auth

    # the same proof with another nullifier must not verify
    words = bytearray.fromhex(answer["public_inputs"])
    words[7 * 32 + 31] ^= 1
    assert not verifier_accepts(dict(answer, public_inputs=words.hex()), tmp_path)


def test_a_request_that_ipp_crypto_computes_differently_is_refused(scenario):
    asked = a_request(scenario, "ecdsa_noaa", 7, 18)
    asked["binding"] = "00" * 32
    done = prove_request(asked, "ecdsa_noaa")
    assert done.returncode == 1 and "binding differs" in done.stderr


def test_an_unregistered_document_cannot_answer(scenario):
    asked = a_request(scenario, "ecdsa_noaa", 7, 18)
    done = prove_request(asked, "rsa_aa")
    assert done.returncode == 1 and "does not hold the leaf" in done.stderr


def test_a_query_the_document_fails_is_refused(scenario):
    asked = a_request(scenario, "ecdsa_noaa", request.MASK_AGE, 99)
    done = prove_request(asked, "ecdsa_noaa")
    assert done.returncode == 1 and "Younger than the query requires" in done.stderr
