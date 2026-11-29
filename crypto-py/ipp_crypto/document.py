"""What the registration circuits commit to: the chain commitments, the private nullifier and the document leaf.

The registry never computes these (they are public outputs of proofs); the phone and the tests do. Each function
mirrors Noir code and is checked against it by tests/vectors/noir.json:
comm_1, private_nullifier and comm_2 come from the reused ZKPassport library (commitment/common), dg15_hash and
document_leaf from circuits/lib/ipp.

Byte strings are passed unpadded; the circuits hold them zero-padded to the sizes below.
"""
from ipp_crypto.packing import pack_be_31, pad
from ipp_crypto.poseidon2 import poseidon2_hash

DG1_SIZE = 95
ECONTENT_SIZE = 700
SIGNED_ATTRIBUTES_SIZE = 256
TBS_CERTIFICATE_SIZE = 1200
DG15_SIZE = 640


def _country_field(country):
    country_bytes = country.encode("ascii")
    if len(country_bytes) != 3:
        raise ValueError("country is three ASCII letters")
    return int.from_bytes(country_bytes, "big")


def comm_1(salt, country, tbs_certificate):
    """Output of `reg_dsc_*`, input of `reg_sod_*`: commits to the issuing country and the DSC certificate."""
    return poseidon2_hash([salt, _country_field(country)] + pack_be_31(pad(tbs_certificate, TBS_CERTIFICATE_SIZE)))


def private_nullifier(dg1, e_content, sod_signature):
    """The document's secret identifier, from data only the chip holds.

    `sod_signature` is the SOD signature as the circuit verifies it: the RSA signature in key-size bytes, or
    r || s for ECDSA with s reduced to the lower half of the group order (the circuit rejects the other one,
    so a document has exactly one private nullifier).
    """
    return poseidon2_hash(
        pack_be_31(pad(dg1, DG1_SIZE)) + pack_be_31(pad(e_content, ECONTENT_SIZE)) + pack_be_31(sod_signature)
    )


def comm_2(salt, country, signed_attributes, dg1, e_content, nullifier_secret):
    """Output of `reg_sod_*`, input of `reg_dg_*`. `nullifier_secret` is the private nullifier."""
    return poseidon2_hash(
        [salt, _country_field(country)]
        + pack_be_31(pad(signed_attributes, SIGNED_ATTRIBUTES_SIZE))
        + [len(signed_attributes)]
        + pack_be_31(pad(dg1, DG1_SIZE))
        + pack_be_31(pad(e_content, ECONTENT_SIZE))
        + [nullifier_secret]
    )


def dg15_hash(dg15):
    """Commitment to the DG15 file (the Active Authentication key), or 0 for a document without DG15."""
    if not dg15:
        return 0
    return poseidon2_hash([len(dg15)] + pack_be_31(pad(dg15, DG15_SIZE)))


def document_leaf(salt, dg1, nullifier_secret, dg15):
    """The leaf `reg_dg_*` outputs and the registry appends to the document tree.

    `dg15` is the DG15 file, or None (or empty) when the SOD lists no DG15.
    """
    return poseidon2_hash([salt] + pack_be_31(pad(dg1, DG1_SIZE)) + [nullifier_secret, dg15_hash(dg15)])
