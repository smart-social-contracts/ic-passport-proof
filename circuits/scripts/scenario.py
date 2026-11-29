"""The fixed scenario behind the tests and fixtures: synthetic passports, a registry that trusts their CSCAs,
and the salts of each registration. Everything is derived from labels, so every run sees the same values.
"""
import base64
import hashlib
import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO / "crypto-py"), str(REPO / "tools" / "synthetic-passport")]

from ipp_crypto.poseidon2 import FIELD_MODULUS  # noqa: E402
from synthetic_passport import circuit_inputs  # noqa: E402
from synthetic_passport.passport import Passport  # noqa: E402
from synthetic_passport.profiles import CERTIFICATE_COUNTRY, PROFILES  # noqa: E402


def _salt(label):
    return int.from_bytes(hashlib.sha256(("ipp fixtures/" + label).encode()).digest(), "big") % FIELD_MODULUS


def _certificate_hash(passport):
    return hashlib.sha256(passport.csca.der).hexdigest()


# The profiles with committed proofs in circuits/fixtures: the canister tests register exactly these.
FIXTURE_PROFILES = ("rsa_aa", "ecdsa_noaa")


class Scenario:
    """The documents of `profiles` (names of tools/synthetic-passport) and a registry that trusts their CSCAs."""

    def __init__(self, profiles):
        self.passports = {name: Passport(PROFILES[name]) for name in profiles}
        # A proposal lists certificates by country and hash, and the registry appends them in that order.
        self._in_registry = sorted(self.passports.values(), key=_certificate_hash)
        self.csca_leaves = [circuit_inputs.csca_leaf(passport) for passport in self._in_registry]

    def csca_proposal(self):
        """The `ipp-csca-proposal/1` (tools/csca-update) that makes an empty registry trust the test CSCAs."""
        add = [
            {
                "der_b64": base64.b64encode(passport.csca.der).decode("ascii"),
                "country": CERTIFICATE_COUNTRY,
                "source": "synthetic",
            }
            for passport in self._in_registry
        ]
        proposal = {
            "format": "ipp-csca-proposal/1",
            "created_at": "2026-11-29T00:00:00Z",
            "sources": [],
            "add": add,
            "remove": [],
        }
        return json.dumps(proposal, separators=(",", ":")) + "\n"

    def leaf_salt(self, profile):
        return _salt(profile + "/leaf")

    def leaf(self, profile):
        """The document leaf that registering `profile` yields."""
        return circuit_inputs.leaf(self.passports[profile], self.leaf_salt(profile))

    def registration(self, profile):
        """(circuit id, inputs) of the three registration proofs of `profile`, in order."""
        passport = self.passports[profile]
        salt_1, salt_2 = _salt(profile + "/1"), _salt(profile + "/2")
        csca_index = self._in_registry.index(passport)
        dsc_id, sod_id, dg_id = circuit_inputs.registration_circuits(passport.profile)
        return [
            (dsc_id, circuit_inputs.reg_dsc(passport, self.csca_leaves, csca_index, salt_1)),
            (sod_id, circuit_inputs.reg_sod(passport, salt_1, salt_2)),
            (dg_id, circuit_inputs.reg_dg(passport, salt_2, self.leaf_salt(profile))),
        ]

    def request(self, profile, leaves, scope_id, binding, current_date, mask, min_age, with_aa=None):
        """(circuit id, inputs) of a request proof. `leaves` is the document tree and contains this document.

        `with_aa` defaults to whether the document has an Active Authentication key; False gives the
        request_noaa proof (chip_auth aa_skipped) for a document that has one.
        """
        passport = self.passports[profile]
        if with_aa is None:
            with_aa = passport.aa_key is not None
        if with_aa:
            circuit_id, build = circuit_inputs.request_aa_circuit(passport), circuit_inputs.request_aa
        else:
            circuit_id, build = "request_noaa", circuit_inputs.request_noaa
        inputs = build(
            passport,
            self.leaf_salt(profile),
            leaves,
            leaves.index(self.leaf(profile)),
            scope_id,
            binding,
            current_date,
            mask,
            min_age,
        )
        return circuit_id, inputs
