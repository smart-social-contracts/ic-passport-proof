"""Constraint/wire counts from a Groth16 .zkey (snarkjs format) or a circom .r1cs, without snarkjs.
   python3 -I circuit-info.py <file.zkey|file.r1cs>
For a zkey, the R1CS constraint count is derived from the A/B coefficient section: snarkjs appends
nPublic + 1 rows (one per public signal plus the constant) after the circuit's constraints, so
constraints = (highest constraint index + 1) - (nPublic + 1)."""
import struct
import sys

import numpy as np

path = sys.argv[1]
with open(path, "rb") as f:
    magic = f.read(4)
    version, nsec = struct.unpack("<II", f.read(8))
    sections = {}
    for _ in range(nsec):
        t, size = struct.unpack("<IQ", f.read(12))
        sections.setdefault(t, []).append((f.tell(), size))
        f.seek(size, 1)

    def at(t):
        f.seek(sections[t][0][0])

    if magic == b"r1cs":
        at(1)
        n8 = struct.unpack("<I", f.read(4))[0]
        f.read(n8)
        nwires, npubout, npubin, nprvin = struct.unpack("<IIII", f.read(16))
        nlabels = struct.unpack("<Q", f.read(8))[0]
        ncons = struct.unpack("<I", f.read(4))[0]
        print(f"r1cs constraints={ncons} wires={nwires} public_out={npubout} public_in={npubin} private_in={nprvin} labels={nlabels}")
    elif magic == b"zkey":
        at(1)
        protocol = struct.unpack("<I", f.read(4))[0]
        at(2)
        n8q = struct.unpack("<I", f.read(4))[0]
        f.read(n8q)
        n8r = struct.unpack("<I", f.read(4))[0]
        f.read(n8r)
        nvars, npub, domain = struct.unpack("<III", f.read(12))
        off, size = sections[4][0]
        f.seek(off)
        ncoef = struct.unpack("<I", f.read(4))[0]
        rec = np.dtype([("m", "<u4"), ("c", "<u4"), ("s", "<u4"), ("v", f"V{n8r}")])
        coefs = np.fromfile(f, dtype=rec, count=ncoef)
        maxc = int(coefs["c"].max())
        print(f"zkey protocol={protocol} (1=groth16) vars={nvars} public={npub} domain=2^{domain.bit_length() - 1} ({domain})"
              f" coefs={ncoef} constraints={maxc + 1 - (npub + 1)}")
    else:
        sys.exit("unknown file type")
