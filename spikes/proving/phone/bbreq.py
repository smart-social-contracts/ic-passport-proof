"""Build and decode bb 6.0.0 msgpack API request files for bbapi_bench (and `bb msgpack run -i`).

  python3 -I bbreq.py build <out.bin> <g1.dat> <g2.dat> <num_points> [<circuit.json> <witness.gz> <vk> <oracle>]...
      request 0: SrsInitSrs with the first <num_points> G1 points of <g1.dat> (64-byte points) and <g2.dat>
      then one CircuitProve per circuit (bytecode and witness gunzipped, as the bb CLI does);
      <oracle> is poseidon2 (bb -t noir-recursive) or keccak (bb -t evm)
  python3 -I bbreq.py decode <responses.bin> <outdir>
      writes <outdir>/<i>/proof and public_inputs (raw 32-byte fields, as `bb prove -o` writes them)

Framing: 4-byte little-endian length, then msgpack of the argument tuple [command], where a command
is the NamedUnion [name, {field: value}] (see bb's api/api_msgpack.cpp and common/named_union.hpp).
Only the subset of msgpack these messages use is implemented. Inputs are local files; the decoder
treats the response file as untrusted and bounds-checks every read."""
import base64
import gzip
import json
import os
import struct
import sys


def pack(o):
    if o is None:
        return b"\xc0"
    if o is True:
        return b"\xc3"
    if o is False:
        return b"\xc2"
    if isinstance(o, int):
        if 0 <= o < 128:
            return bytes([o])
        if 0 <= o < 2**32:
            return b"\xce" + struct.pack(">I", o)
        return b"\xcf" + struct.pack(">Q", o)
    if isinstance(o, str):
        b = o.encode()
        if len(b) < 32:
            return bytes([0xA0 | len(b)]) + b
        return b"\xdb" + struct.pack(">I", len(b)) + b
    if isinstance(o, (bytes, bytearray)):
        return b"\xc6" + struct.pack(">I", len(o)) + bytes(o)
    if isinstance(o, list):
        head = bytes([0x90 | len(o)]) if len(o) < 16 else b"\xdd" + struct.pack(">I", len(o))
        return head + b"".join(pack(x) for x in o)
    if isinstance(o, dict):
        head = bytes([0x80 | len(o)]) if len(o) < 16 else b"\xdf" + struct.pack(">I", len(o))
        return head + b"".join(pack(k) + pack(v) for k, v in o.items())
    raise TypeError(type(o))


class Reader:
    def __init__(self, data):
        self.d, self.p = data, 0

    def take(self, n):
        if n < 0 or self.p + n > len(self.d):
            raise ValueError("truncated msgpack")
        b = self.d[self.p:self.p + n]
        self.p += n
        return b

    def u(self, n):
        return int.from_bytes(self.take(n), "big")

    def obj(self, depth=0):
        if depth > 32:
            raise ValueError("msgpack nested too deep")
        t = self.u(1)
        if t < 0x80:
            return t
        if t >= 0xE0:
            return t - 256
        if 0x80 <= t <= 0x8F:
            return {self.obj(depth + 1): self.obj(depth + 1) for _ in range(t & 0x0F)}
        if 0x90 <= t <= 0x9F:
            return [self.obj(depth + 1) for _ in range(t & 0x0F)]
        if 0xA0 <= t <= 0xBF:
            return self.take(t & 0x1F).decode("utf-8", "replace")
        simple = {0xC0: None, 0xC2: False, 0xC3: True}
        if t in simple:
            return simple[t]
        if t in (0xC4, 0xC5, 0xC6):
            return bytes(self.take(self.u({0xC4: 1, 0xC5: 2, 0xC6: 4}[t])))
        if t in (0xCC, 0xCD, 0xCE, 0xCF):
            return self.u({0xCC: 1, 0xCD: 2, 0xCE: 4, 0xCF: 8}[t])
        if t in (0xD9, 0xDA, 0xDB):
            return self.take(self.u({0xD9: 1, 0xDA: 2, 0xDB: 4}[t])).decode("utf-8", "replace")
        if t in (0xDC, 0xDD):
            return [self.obj(depth + 1) for _ in range(self.u(2 if t == 0xDC else 4))]
        if t in (0xDE, 0xDF):
            return {self.obj(depth + 1): self.obj(depth + 1) for _ in range(self.u(2 if t == 0xDE else 4))}
        raise ValueError(f"unsupported msgpack type 0x{t:02x}")


def frame(msg):
    return struct.pack("<I", len(msg)) + msg


def build(out, g1, g2, num_points, circuits):
    with open(g1, "rb") as f:
        points = f.read(64 * num_points)
    if len(points) != 64 * num_points:
        sys.exit(f"{g1} has fewer than {num_points} points")
    with open(g2, "rb") as f:
        g2b = f.read()
    with open(out, "wb") as o:
        o.write(frame(pack([["SrsInitSrs", {"points_buf": points, "num_points": num_points, "g2_point": g2b}]])))
        for c, w, vk, oracle in circuits:
            with open(c) as f:
                bytecode = gzip.decompress(base64.b64decode(json.load(f)["bytecode"]))
            with open(w, "rb") as f:
                witness = gzip.decompress(f.read())
            with open(vk, "rb") as f:
                vkb = f.read()
            cmd = ["CircuitProve", {
                "circuit": {"name": os.path.basename(c), "bytecode": bytecode, "verification_key": vkb},
                "witness": witness,
                "settings": {"ipa_accumulation": False, "oracle_hash_type": oracle, "disable_zk": False,
                             "optimized_solidity_verifier": False},
            }]
            o.write(frame(pack([cmd])))
            print(f"{c}: bytecode {len(bytecode)} B, witness {len(witness)} B, vk {len(vkb)} B")
    print(f"wrote {out} ({os.path.getsize(out)} bytes)")


def decode(path, outdir):
    data = open(path, "rb").read()
    p, i = 0, 0
    while p + 4 <= len(data):
        n = struct.unpack("<I", data[p:p + 4])[0]
        msg = data[p + 4:p + 4 + n]
        if len(msg) != n:
            sys.exit("truncated response file")
        p += 4 + n
        name, body = Reader(msg).obj()
        if name == "CircuitProveResponse":
            d = os.path.join(outdir, str(i))
            os.makedirs(d, exist_ok=True)
            for key, fname in (("proof", "proof"), ("public_inputs", "public_inputs")):
                with open(os.path.join(d, fname), "wb") as f:
                    f.write(b"".join(body[key]))
            print(f"response {i}: {name}, proof {len(body['proof'])} fields, {len(body['public_inputs'])} public inputs -> {d}")
        else:
            print(f"response {i}: {name} {body if name == 'ErrorResponse' else ''}")
        i += 1


if __name__ == "__main__":
    if sys.argv[1] == "build":
        rest = sys.argv[6:]
        if len(rest) % 4:
            sys.exit("circuits come in groups of <circuit.json> <witness.gz> <vk> <oracle>")
        build(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), [rest[k:k + 4] for k in range(0, len(rest), 4)])
    elif sys.argv[1] == "decode":
        decode(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
