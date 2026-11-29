import pytest

from ipp_crypto import public_inputs
from ipp_crypto.poseidon2 import FIELD_MODULUS

REQUEST = {
    "tree_root": 11,
    "scope_id": 12,
    "binding_hi": 13,
    "binding_lo": 14,
    "current_date": 20261129,
    "mask": 7,
    "min_age": 18,
    "nullifier": 15,
    "nationality": int.from_bytes(b"UTO", "big"),
    "chip_auth": public_inputs.CHIP_AUTH_AA_FRESH,
}


def test_request_layout_is_the_protocol_order():
    data = public_inputs.pack("request_noaa", REQUEST)
    assert len(data) == 320
    words = [int.from_bytes(data[i : i + 32], "big") for i in range(0, 320, 32)]
    assert words == [11, 12, 13, 14, 20261129, 7, 18, 15, 0x55544F, 1]
    assert public_inputs.parse("request_aa_rsa", data) == REQUEST


@pytest.mark.parametrize(
    "circuit_id, names",
    [
        ("reg_dsc_rsa4096_sha256", ("csca_root", "comm_1")),
        ("reg_sod_p256_sha256", ("comm_1", "comm_2")),
        ("reg_dg_sha256", ("comm_2", "leaf")),
        ("reg_dg_sha1_sa_sha256", ("comm_2", "leaf")),
    ],
)
def test_registration_layouts(circuit_id, names):
    assert public_inputs.layout(circuit_id) == names
    values = {names[0]: 1, names[1]: FIELD_MODULUS - 1}
    data = public_inputs.pack(circuit_id, values)
    assert data == (1).to_bytes(32, "big") + (FIELD_MODULUS - 1).to_bytes(32, "big")
    assert public_inputs.parse(circuit_id, data) == values


@pytest.mark.parametrize("circuit_id", ["request", "reg_dscx_rsa", "outer", ""])
def test_unknown_circuits_are_rejected(circuit_id):
    with pytest.raises(ValueError):
        public_inputs.layout(circuit_id)


def test_parse_rejects_wrong_length_and_non_canonical_words():
    good = public_inputs.pack("reg_dg_sha256", {"comm_2": 1, "leaf": 2})
    with pytest.raises(ValueError):
        public_inputs.parse("reg_dg_sha256", good + bytes(32))
    with pytest.raises(ValueError):
        public_inputs.parse("reg_dg_sha256", good[:63])
    with pytest.raises(ValueError):
        public_inputs.parse("reg_dg_sha256", good[:32] + FIELD_MODULUS.to_bytes(32, "big"))


def test_pack_rejects_missing_extra_and_out_of_range_values():
    with pytest.raises(ValueError):
        public_inputs.pack("reg_dg_sha256", {"comm_2": 1})
    with pytest.raises(ValueError):
        public_inputs.pack("reg_dg_sha256", {"comm_2": 1, "leaf": 2, "extra": 3})
    with pytest.raises(ValueError):
        public_inputs.pack("reg_dg_sha256", {"comm_2": 1, "leaf": FIELD_MODULUS})


def test_nationality_text():
    assert public_inputs.nationality_text(0x55544F) == "UTO"
    assert public_inputs.nationality_text(0) is None
    with pytest.raises(ValueError):
        public_inputs.nationality_text(1 << 24)
