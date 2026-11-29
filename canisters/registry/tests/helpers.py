"""Test doubles and builders for the registry's host tests.

- MemMap behaves like Basilisk's StableBTreeMap: values are copied in and out (as if serialised), only types the
  stable encoding holds are accepted (ints must fit in 64 signed bits), and range() orders keys like the encoding.
- Env is a settable clock and controller set.
- mock_proof is the mock verifier's rule (canisters/mock_verifier): a "proof" is a sha256 commitment to the inputs.
- synthetic_cert builds a structurally valid X.509 certificate marked as synthetic. It is not signed by anyone.
"""
import copy
import hashlib
import json

from ipp_registry import core, protocol as P
from ipp_registry.core import ApiError, Maps, Registry

T0 = 1_795_953_600_000_000_000  # 2026-11-29T12:00:00Z
SEC = 10**9
REGISTRY_ID = bytes.fromhex("00000000000000010101")  # a canister id's raw bytes
CONTROLLER = b"\x01" * 29
REQUESTER = b"\x02" * 29
OTHER = b"\x03" * 29
REGISTRAR = b"\x05" * 29  # makes the requests that register() registers for, so REQUESTER's rate limit stays untouched
STRANGER = b"\x06" * 29  # not an allowed requester


def _check(v):
    if v is None or isinstance(v, (bool, str, bytes)):
        return
    if isinstance(v, int):
        if not -(1 << 63) <= v < 1 << 63:
            raise OverflowError("int does not fit the stable encoding: %d" % v)
        return
    if isinstance(v, (list, tuple)):
        for x in v:
            _check(x)
        return
    if isinstance(v, dict):
        for k, x in v.items():
            _check(k)
            _check(x)
        return
    raise TypeError("type not storable: %s" % type(v).__name__)


def _order(k):
    if isinstance(k, bool):
        raise TypeError("bool key")
    if isinstance(k, int):
        return (2, k)
    if isinstance(k, str):
        b = k.encode("utf-8")
        return (4, len(b), b)
    if isinstance(k, bytes):
        return (5, len(k), k)
    raise TypeError("key type %s" % type(k).__name__)


class MemMap:
    def __init__(self):
        self.d = {}

    def get(self, k):
        _order(k)
        return copy.deepcopy(self.d.get(k))

    def insert(self, k, v):
        _order(k)
        _check(v)
        old = self.d.get(k)
        self.d[k] = copy.deepcopy(v)
        return old

    def remove(self, k):
        return self.d.pop(k, None)

    def contains_key(self, k):
        return k in self.d

    def len(self):
        return len(self.d)

    def range(self, start, end=None, limit=1000):
        lo = _order(start)
        hi = _order(end) if end is not None else None
        ks = sorted((k for k in self.d if _order(k) >= lo and (hi is None or _order(k) < hi)), key=_order)
        return [(k, copy.deepcopy(self.d[k])) for k in ks[:limit]]


class Env:
    def __init__(self, now=T0):
        self.t = now
        self.controllers = {CONTROLLER}

    def now(self):
        return self.t

    def self_id(self):
        return REGISTRY_ID

    def is_controller(self, caller):
        return caller in self.controllers


def new_registry(test_mode=True, now=T0, requesters=(REQUESTER, OTHER, REGISTRAR)):
    env = Env(now)
    reg = Registry(Maps(**{n: MemMap() for n in Maps.NAMES}), env)
    reg.init(CONTROLLER, "rrkah-fqaaa-aaaaa-aaaaq-cai", test_mode, list(requesters))
    return reg, env


# ---- mock verifier -------------------------------------------------------------------------------------------------

def mock_proof(circuit_id, public_inputs):
    return hashlib.sha256(b"ipp/mock-proof/v1" + P.lp(circuit_id.encode()) + public_inputs).digest()


class MockVerifier:
    def __init__(self):
        self.calls = 0
        self.fail_next = None  # an exception to raise on the next call, to test rollback

    def __call__(self, cid, proof, pis):
        self.calls += 1
        if self.fail_next is not None:
            e, self.fail_next = self.fail_next, None
            raise e
        if proof == mock_proof(cid, pis):
            return True, None
        return False, "mock verifier: proof does not match the public inputs"


# The flows of main.py, with a synchronous verifier in place of the inter-canister call.

def submit(reg, verifier, rid, proof):
    try:
        t = reg.begin_submit(rid, proof)
    except ApiError as e:
        return "Err", str(e)
    try:
        ok, err = verifier(t["circuit_id"], t["proof"], t["public_inputs"])
    except Exception as e:  # the call was rejected (trap in the verifier)
        ok, err = False, "verifier call failed: %r" % e
    try:
        return "Ok", reg.finish_submit(t, ok, err)
    except ApiError as e:
        return "Err", str(e)


def register(reg, verifier, proofs, rid=None):
    """register_document for request `rid`; by default a new request of REGISTRAR, so each call has its own budget."""
    if rid is None:
        rid = create(reg, caller=REGISTRAR)
    try:
        t = reg.begin_register(rid, proofs)
    except ApiError as e:
        return "Err", str(e)
    failure = None
    for i, (cid, pf, pis) in enumerate(t["steps"]):
        try:
            ok, err = verifier(cid, pf, pis)
        except Exception as e:
            ok, err = False, "verifier call failed: %r" % e
        if not ok:
            failure = (i, err)
            break
    try:
        return "Ok", reg.finish_register(t, failure)
    except ApiError as e:
        return "Err", str(e)


def allow(reg, principal):
    """Make `principal` an allowed requester, unless it is one already."""
    if principal not in reg.requesters():
        reg.add_requester(CONTROLLER, principal)


def create(reg, caller=REQUESTER, scope="age-check", mask=2, min_age=18, ttl=300 * SEC, rand=None):
    spec = {"scope": scope, "mask": mask, "min_age": min_age, "expires_at_ns": reg.env.now() + ttl}
    reg.begin_create_request(caller, spec)
    rand = rand if rand is not None else hashlib.sha256(b"rand" + spec["scope"].encode() + bytes([mask])
                                                        + reg.env.now().to_bytes(8, "big")).digest()
    return reg.finish_create_request(caller, spec, rand)


# ---- proofs --------------------------------------------------------------------------------------------------------

def words(*ints):
    return b"".join(P.u256be(x) for x in ints)


def word_seed(s):
    return P.field31(hashlib.sha256(b"ipp/test/word" + s.encode()).digest())


def nat_word(code):
    return int.from_bytes(code.encode("ascii"), "big") if code else 0


def request_inputs(info, root, nul, chip=0, nat=None, **override):
    """The 10 request-circuit public inputs for `info` (a request_info dict); keyword overrides use the input names."""
    hi, lo = P.binding_halves(info["binding"])
    vals = {
        "tree_root": root,
        "scope_id": int.from_bytes(info["scope_id"], "big"),
        "binding_hi": hi,
        "binding_lo": lo,
        "current_date": 20261129,
        "mask": info["mask"],
        "min_age": info["min_age"],
        "nullifier": nul,
        "nationality": nat_word(nat),
        "chip_auth": chip,
    }
    vals.update(override)
    return words(*(vals[n] for n in P.REQUEST_INPUTS))


def request_proof(public_inputs, circuit_id="request_noaa", proof=None):
    return {"circuit_id": circuit_id, "public_inputs": public_inputs,
            "proof": proof if proof is not None else mock_proof(circuit_id, public_inputs)}


def registration_proofs(csca_root, leaf, comm_1=None, comm_2=None, comm_1b=None, comm_2b=None):
    c1 = comm_1 if comm_1 is not None else word_seed("comm_1/%d" % leaf)
    c2 = comm_2 if comm_2 is not None else word_seed("comm_2/%d" % leaf)
    steps = [
        ("reg_dsc_rsa4096_sha256", words(csca_root, c1)),
        ("reg_sod_rsa2048_sha256", words(comm_1b if comm_1b is not None else c1, c2)),
        ("reg_dg_sha256", words(comm_2b if comm_2b is not None else c2, leaf)),
    ]
    return [{"circuit_id": c, "public_inputs": pis, "proof": mock_proof(c, pis)} for c, pis in steps]


# ---- synthetic certificates and proposals --------------------------------------------------------------------------

def _tlv(tag, content):
    n = len(content)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + content


def _seq(*parts):
    return _tlv(0x30, b"".join(parts))


def _oid(*arcs):
    out = bytearray([40 * arcs[0] + arcs[1]])
    for a in arcs[2:]:
        enc = [a & 0x7F]
        a >>= 7
        while a:
            enc.append(0x80 | (a & 0x7F))
            a >>= 7
        out.extend(reversed(enc))
    return _tlv(0x06, bytes(out))


def _name(country, cn):
    rdns = b""
    if country is not None:
        rdns += _tlv(0x31, _seq(_oid(2, 5, 4, 6), _tlv(0x13, country.encode())))
    rdns += _tlv(0x31, _seq(_oid(2, 5, 4, 3), _tlv(0x0C, cn.encode())))
    return _tlv(0x30, rdns)


def _int(n):
    b = n.to_bytes((n.bit_length() + 8) // 8, "big")  # a leading zero byte when the top bit is set
    return _tlv(0x02, b)


def synthetic_rsa_modulus(seed, bits=2048):
    """Random-looking odd number of exactly `bits` bits (not a real RSA modulus: nothing here is ever signed)."""
    out, i = b"", 0
    while len(out) < bits // 8:
        out += hashlib.sha256(b"mod/%s/%d" % (seed, i)).digest()
        i += 1
    n = int.from_bytes(out[: bits // 8], "big") | (1 << (bits - 1)) | 1
    return n


def synthetic_cert(country="UT", serial=1, not_before="20250101000000Z", not_after="20360101000000Z", key=None,
                   kind="rsa", exponent=65537):
    """A structurally valid, unsigned certificate. CN says it is synthetic. `kind` "rsa" (2048-bit) or "ec"
    (P-256, uncompressed point); `key` overrides the modulus (int) or X || Y (64 bytes)."""
    cn = "IPP SYNTHETIC TEST CSCA %d - NOT A REAL CERTIFICATE" % serial
    seed = ("%s/%d" % (country, serial)).encode()
    if kind == "rsa":
        n = key if key is not None else synthetic_rsa_modulus(seed)
        spki = _seq(_seq(_oid(1, 2, 840, 113549, 1, 1, 1), _tlv(0x05, b"")),
                    _tlv(0x03, b"\x00" + _seq(_int(n), _int(exponent))))
        alg = _seq(_oid(1, 2, 840, 113549, 1, 1, 11), _tlv(0x05, b""))
    else:
        xy = key if key is not None else hashlib.sha256(b"x/" + seed).digest() + hashlib.sha256(b"y/" + seed).digest()
        spki = _seq(_seq(_oid(1, 2, 840, 10045, 2, 1), _oid(1, 2, 840, 10045, 3, 1, 7)), _tlv(0x03, b"\x00\x04" + xy))
        alg = _seq(_oid(1, 2, 840, 10045, 4, 3, 2))
    tbs = _seq(
        _tlv(0xA0, _tlv(0x02, b"\x02")),
        _tlv(0x02, serial.to_bytes(4, "big")),
        alg,
        _name(country, cn),
        _seq(_tlv(0x18, not_before.encode()), _tlv(0x18, not_after.encode())),
        _name(country, cn),
        spki,
    )
    return _seq(tbs, alg, _tlv(0x03, b"\x00" + b"\x55" * 64))


def cert_sha(der):
    return hashlib.sha256(der).hexdigest()


def b64(der):
    import base64
    return base64.b64encode(der).decode("ascii")


SOURCE_URL = "https://example.invalid/masterlist.ml"


def proposal_text(add=(), remove=(), sources=None, created_at="2026-11-29T00:00:00Z", newline=True):
    """add: (der, country, source); remove: (cert_sha256 hex, reason). Written like tools/csca-update does."""
    if sources is None:
        sources = [{"url": SOURCE_URL, "sha256": "ab" * 32, "signer_subject": "CN=Synthetic master list signer"}] \
            if any(s != "synthetic" for _, _, s in add) else []
    p = {
        "format": "ipp-csca-proposal/1",
        "created_at": created_at,
        "sources": sources,
        "add": [{"der_b64": b64(d), "country": c, "source": s} for d, c, s in add],
        "remove": [{"cert_sha256": h, "reason": r} for h, r in remove],
    }
    return json.dumps(p, separators=(",", ":")) + ("\n" if newline else "")


def with_anchor(reg, der=None, country=None):
    """Apply a synthetic trust anchor (Utopia in test mode, NL otherwise); returns the current csca_root as int."""
    country = country or ("UT" if reg.test_mode else "NL")
    der = der or synthetic_cert(country)
    source = "synthetic" if reg.test_mode else SOURCE_URL
    pid = reg.propose_update(CONTROLLER, proposal_text(add=[(der, country, source)]))
    reg.apply_update(CONTROLLER, pid)
    return int.from_bytes(reg.csca_root(), "big")


def ready(test_mode=True):
    """A registry with one trust anchor and one registered document. Returns (reg, env, verifier, tree_root)."""
    reg, env = new_registry(test_mode)
    ver = MockVerifier()
    root = with_anchor(reg)
    status, info = register(reg, ver, registration_proofs(root, word_seed("leaf-0")))
    assert status == "Ok", info
    return reg, env, ver, int.from_bytes(info["root"], "big")


__all__ = [n for n in dir() if not n.startswith("__")] + ["core", "P", "ApiError"]
