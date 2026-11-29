#!/usr/bin/env python3
"""Regenerate crypto-py/tests/vectors/noir.json from the Noir functions that ipp_crypto mirrors.

    circuits/vectors/generate.py      (needs the pinned nargo on PATH; see circuits/README.md)

The inputs are derived from fixed labels, so the file only changes when the Noir code or this script does.
CI regenerates it and fails on a difference.
"""
import hashlib
import json
import pathlib
import subprocess

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE.parents[1] / "crypto-py" / "tests" / "vectors" / "noir.json"
FIELD_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617

# A synthetic TD3 MRZ (country UTO, Utopia) inside a DG1 file: tag 61, length 5B, tag 5F1F, length 58.
MRZ = "P<UTOSPECIMEN<<VECTOR<<<<<<<<<<<<<<<<<<<<<<<" + "X00000001<UTO9001011F3501017<<<<<<<<<<<<<<02"
DG1 = bytes([0x61, 0x5B, 0x5F, 0x1F, 0x58]) + MRZ.encode("ascii")


def some_bytes(label, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(f"ipp/vectors/{label}/{counter}".encode()).digest()
        counter += 1
    return out[:length]


def some_field(label):
    return int.from_bytes(some_bytes(label, 32), "big") % FIELD_MODULUS


def inputs():
    """Unpadded values. Byte strings are zero-padded to the circuit's array sizes in prover_toml()."""
    return {
        "fields": [some_field(f"field/{i}") for i in range(10)],
        "index_24": 0xABCDE5,
        "path_24": [some_field(f"path24/{i}") for i in range(24)],
        "index_16": 0x1234,
        "path_16": [some_field(f"path16/{i}") for i in range(16)],
        "country": "UTO",
        "csca_expiry": 2051222400,
        "csca_fingerprint": some_field("fingerprint"),
        "rsa_4096_key": b"\xc1" + some_bytes("rsa4096", 511),
        "p384_key": some_bytes("p384", 96),
        "tbs_certificate": some_bytes("tbs", 531),
        "dg1": DG1,
        "e_content": some_bytes("econtent", 302),
        "signed_attributes": some_bytes("signedattrs", 104),
        "sod_signature_rsa_2048": some_bytes("sodsig/rsa", 256),
        "sod_signature_p256": some_bytes("sodsig/p256", 64),
        "dg15": some_bytes("dg15", 165),
        "binding_hi": int.from_bytes(some_bytes("binding", 16), "big"),
    }


PADDED_SIZES = {"tbs_certificate": 1200, "dg1": 95, "e_content": 700, "signed_attributes": 256, "dg15": 640}


def toml_value(value):
    if isinstance(value, bytes):
        return "[" + ", ".join(str(b) for b in value) + "]"
    if isinstance(value, list):
        return "[" + ", ".join(f'"{v}"' for v in value) + "]"
    return f'"{value}"'


def prover_toml(values):
    padded = dict(values)
    for name, size in PADDED_SIZES.items():
        padded[name] = values[name].ljust(size, b"\0")
    padded["signed_attributes_size"] = len(values["signed_attributes"])
    padded["dg15_len"] = len(values["dg15"])
    return "".join(f"{name} = {toml_value(value)}\n" for name, value in padded.items())


def parse_value(text):
    if text.startswith("["):
        return [int(item, 0) for item in text.strip("[]").split(", ")]
    return int(text, 0)


def run_noir(values):
    (HERE / "Prover.toml").write_text(prover_toml(values))
    done = subprocess.run(
        ["nargo", "execute", "--package", "vectors"], cwd=HERE, check=True, capture_output=True, text=True
    )
    lines = [line for line in done.stdout.splitlines() if "=" in line and not line.startswith("[")]
    return {name: parse_value(value) for name, value in (line.split("=", 1) for line in lines)}


def as_json(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, list):
        return [as_json(item) for item in value]
    if isinstance(value, int):
        return hex(value)
    return value


def main():
    values = inputs()
    outputs = run_noir(values)
    document = {
        "source": "circuits/vectors (nargo execute); regenerate with circuits/vectors/generate.py",
        "inputs": {name: as_json(value) for name, value in values.items()},
        "outputs": {name: as_json(value) for name, value in outputs.items()},
    }
    OUT.write_text(json.dumps(document, indent=1) + "\n")
    print(f"wrote {OUT} ({len(outputs)} outputs)")


if __name__ == "__main__":
    main()
