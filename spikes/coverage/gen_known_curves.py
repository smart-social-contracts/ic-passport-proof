"""Generate known_curves.json: explicit domain parameters of named EC curves, taken from the local OpenSSL.

Used by parse_masterlists.py to name EC keys that carry explicit curve parameters (p, a, b, G, n, h).
Run: python3 -I gen_known_curves.py known_curves.json
"""
import json, re, subprocess, sys

# Curves that can occur in ICAO 9303 documents plus a few neighbours (name used by OpenSSL).
CURVES = [
    "prime192v1", "secp224r1", "prime256v1", "secp384r1", "secp521r1", "secp256k1",
    "brainpoolP192r1", "brainpoolP224r1", "brainpoolP256r1", "brainpoolP320r1",
    "brainpoolP384r1", "brainpoolP512r1",
]
FRIENDLY = {"prime192v1": "secp192r1 (NIST P-192)", "secp224r1": "secp224r1 (NIST P-224)",
            "prime256v1": "secp256r1 (NIST P-256)", "secp384r1": "secp384r1 (NIST P-384)",
            "secp521r1": "secp521r1 (NIST P-521)"}


def parse(text):
    def block(label):
        inline = re.search(r"^" + label + r":[ \t]+(\d+)(?: \(0x[0-9a-f]+\))?[ \t]*$", text, re.M)
        if inline:
            return int(inline.group(1))
        m = re.search(r"^" + label + r":\s*\n((?:[ \t]+[0-9a-f:]+\n)+)", text, re.M)
        return int(m.group(1).replace(":", "").replace(" ", "").replace("\n", ""), 16)
    gm = re.search(r"Generator \(uncompressed\):\s*\n((?:[ \t]+[0-9a-f:]+\n)+)", text)
    g = bytes.fromhex(gm.group(1).replace(":", "").replace(" ", "").replace("\n", ""))
    n = (len(g) - 1) // 2
    cof = re.search(r"Cofactor:\s*(\d+)", text)
    return {"p": hex(block("Prime")), "a": hex(block("A")), "b": hex(block("B")),
            "gx": hex(int.from_bytes(g[1:1 + n], "big")), "gy": hex(int.from_bytes(g[1 + n:], "big")),
            "n": hex(block("Order")), "h": int(cof.group(1)) if cof else 1}


out = {}
for c in CURVES:
    r = subprocess.run(["openssl", "ecparam", "-name", c, "-param_enc", "explicit", "-text", "-noout"],
                       capture_output=True, text=True)
    if r.returncode:
        print("skip", c, r.stderr.strip()[:80], file=sys.stderr)
        continue
    d = parse(r.stdout)
    d["bits"] = int(d["p"], 16).bit_length()
    d["friendly"] = FRIENDLY.get(c, c)
    out[c] = d
json.dump(out, open(sys.argv[1], "w"), indent=1, sort_keys=True)
print("curves:", ", ".join(out))
