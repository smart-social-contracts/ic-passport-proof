import json
import pathlib

import pytest

VECTORS = pathlib.Path(__file__).parent / "vectors"


def _decode(value):
    """Vector files hold integers as "0x..." strings and byte strings as plain hex."""
    if isinstance(value, list):
        return [_decode(item) for item in value]
    if isinstance(value, str) and value.startswith("0x"):
        return int(value, 16)
    return value


@pytest.fixture(scope="session")
def noir():
    """Inputs and outputs of the Noir functions, from `nargo execute` (circuits/vectors/generate.py)."""
    document = json.loads((VECTORS / "noir.json").read_text())
    inputs = {name: _decode(value) for name, value in document["inputs"].items()}
    for name in (
        "rsa_4096_key",
        "p384_key",
        "tbs_certificate",
        "dg1",
        "e_content",
        "signed_attributes",
        "sod_signature_rsa_2048",
        "sod_signature_p256",
        "dg15",
    ):
        inputs[name] = bytes.fromhex(inputs[name])
    outputs = {name: _decode(value) for name, value in document["outputs"].items()}
    return {"in": inputs, "out": outputs}
