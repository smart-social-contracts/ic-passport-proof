"""Public inputs of the circuits: 32-byte big-endian words in a fixed order.

This is the `public_inputs` blob of a `Proof` (protocol section 8) and the file `bb prove` writes. The order per
circuit is fixed in circuits/PUBLIC_INPUTS.md, which is generated from the compiled circuits.
"""
from ipp_crypto.poseidon2 import FIELD_MODULUS, check_field

# One layout per circuit family. A circuit_id is the family name plus the algorithm it handles,
# e.g. "reg_dsc_rsa4096_sha256", "reg_dg_sha256", "request_noaa", "request_aa_rsa".
LAYOUTS = {
    "reg_dsc": ("csca_root", "comm_1"),
    "reg_sod": ("comm_1", "comm_2"),
    "reg_dg": ("comm_2", "leaf"),
    "request": (
        "tree_root",
        "scope_id",
        "binding_hi",
        "binding_lo",
        "current_date",
        "mask",
        "min_age",
        "nullifier",
        "nationality",
        "chip_auth",
    ),
}

# Values of the `chip_auth` public input (protocol section 4)
CHIP_AUTH_NONE_UNSUPPORTED = 0
CHIP_AUTH_AA_FRESH = 1
CHIP_AUTH_AA_SKIPPED = 2


def layout(circuit_id):
    """The names of a circuit's public inputs, in order."""
    for family, names in LAYOUTS.items():
        if circuit_id.startswith(family + "_"):
            return names
    raise ValueError("unknown circuit: %s" % circuit_id)


def pack(circuit_id, values):
    """Encode a dict of named public inputs as the words of `circuit_id`."""
    names = layout(circuit_id)
    if set(values) != set(names):
        raise ValueError("%s takes exactly: %s" % (circuit_id, ", ".join(names)))
    return b"".join(check_field(values[name]).to_bytes(32, "big") for name in names)


def parse(circuit_id, data):
    """Decode the words of `circuit_id` into a dict of named integers.

    Rejects a wrong length and any word that is not a canonical field element, so two different blobs never
    parse to the same values.
    """
    names = layout(circuit_id)
    if len(data) != 32 * len(names):
        raise ValueError("%s has %d public inputs" % (circuit_id, len(names)))
    words = [int.from_bytes(data[32 * i : 32 * i + 32], "big") for i in range(len(names))]
    if any(word >= FIELD_MODULUS for word in words):
        raise ValueError("public input is not a field element")
    return dict(zip(names, words))


def nationality_text(value):
    """The disclosed nationality as its three letters, or None when it was not asked (value 0)."""
    if value == 0:
        return None
    if not 0 < value < 1 << 24:
        raise ValueError("nationality is three bytes")
    return value.to_bytes(3, "big").decode("ascii")
