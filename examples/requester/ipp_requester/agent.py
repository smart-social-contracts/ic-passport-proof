"""A minimal IC agent for a requester: an Ed25519 identity, signed update calls through the v3 (synchronous) call
endpoint, polling `read_state` if the node answers 202, and a full check of every certificate before its reply is used.

What the certificate check covers (IC interface specification, "Certification"): the hash tree's root hash is signed
by the subnet's BLS key; that key comes from a delegation certificate signed by the root key; the delegation covers
the canister; and the certificate is recent. A boundary node can therefore neither forge nor alter a reply.

Ed25519 is the `cryptography` package's. Everything else is the standard library, py_ecc for the pairing (bls.py), and
the small CBOR and Candid modules next to this one.
"""
import hashlib
import os
import secrets
import time
import urllib.error
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import bls, cbor
from .principal import Principal

# The IC mainnet root key (DER). A client must never fetch the root key from the network it is checking; a local
# replica's key (PocketIC, dfx) is passed in explicitly.
MAINNET_ROOT_KEY = bytes.fromhex(
    "308182301d060d2b0601040182dc7c0503010201060c2b0601040182dc7c05030201036100814c0e6ec71fab583b08bd81373c255c3c371b2e"
    "84863c98a4f1e08b74235d14fb5d9c0cd546d9685f913a0c0b2cc5341583bf4b4392e467db96d65b9bb4cb717112f8472e0d5a4d14505ffd7"
    "484b01291091c5f87b98883463f98091a0baaae"
)
_BLS_DER_PREFIX = MAINNET_ROOT_KEY[:-96]
_ED25519_DER_PREFIX = bytes.fromhex("302a300506032b6570032100")
INGRESS_EXPIRY_NS = 4 * 60 * 10**9


class IcError(Exception):
    """The call failed: a transport error, an answer that is not what the protocol allows, or a bad certificate."""


class Rejected(IcError):
    """The canister or the system rejected the call."""

    def __init__(self, code, message, error_code=None):
        super().__init__("rejected (code %s): %s" % (code, message))
        self.code, self.reject_message, self.error_code = code, message, error_code


class Identity:
    """An Ed25519 key in a PKCS#8 PEM file (the format of `openssl genpkey -algorithm ed25519` and of dfx)."""

    def __init__(self, key: Ed25519PrivateKey):
        self._key = key
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.der_public_key = _ED25519_DER_PREFIX + raw
        self.principal = Principal.self_authenticating(self.der_public_key)

    @classmethod
    def load_or_create(cls, path: str) -> "Identity":
        if not os.path.exists(path):
            pem = Ed25519PrivateKey.generate().private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(pem)
        with open(path, "rb") as f:
            key = serialization.load_pem_private_key(f.read(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise IcError("%s is not an Ed25519 key" % path)
        return cls(key)

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)


# ------------------------------------------------------------------------------------------------ request ids


def _leb128(n: int) -> bytes:
    out = bytearray()
    while True:
        byte, n = n & 0x7F, n >> 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _hash_value(value) -> bytes:
    if isinstance(value, str):
        return hashlib.sha256(value.encode()).digest()
    if isinstance(value, (bytes, bytearray)):
        return hashlib.sha256(value).digest()
    if isinstance(value, int):
        return hashlib.sha256(_leb128(value)).digest()
    if isinstance(value, list):
        return hashlib.sha256(b"".join(_hash_value(v) for v in value)).digest()
    if isinstance(value, dict):
        return request_id(value)
    raise IcError("cannot hash %s" % type(value).__name__)


def request_id(content: dict) -> bytes:
    """The representation-independent hash of a request's content."""
    pairs = sorted(hashlib.sha256(k.encode()).digest() + _hash_value(v) for k, v in content.items())
    return hashlib.sha256(b"".join(pairs)).digest()


# ------------------------------------------------------------------------------------------------ hash trees


def tree_hash(tree) -> bytes:
    def h(tag: bytes, *parts: bytes) -> bytes:
        return hashlib.sha256(bytes([len(tag)]) + tag + b"".join(parts)).digest()

    kind = tree[0]
    if kind == 0:
        return h(b"ic-hashtree-empty")
    if kind == 1:
        return h(b"ic-hashtree-fork", tree_hash(tree[1]), tree_hash(tree[2]))
    if kind == 2:
        return h(b"ic-hashtree-labeled", tree[1], tree_hash(tree[2]))
    if kind == 3:
        return h(b"ic-hashtree-leaf", tree[1])
    if kind == 4:
        return tree[1]
    raise IcError("bad hash tree node")


def _children(tree):
    """The labeled subtrees directly under `tree`, through forks."""
    if tree[0] == 1:
        return _children(tree[1]) + _children(tree[2])
    if tree[0] == 2:
        return [(tree[1], tree[2])]
    return []


def lookup(tree, path):
    """The leaf at `path` (a list of labels), or None if the tree does not show it."""
    for label in path:
        tree = next((sub for lab, sub in _children(tree) if lab == label), None)
        if tree is None:
            return None
    return tree[1] if tree[0] == 3 else None


def subtree(tree, path):
    for label in path:
        tree = next((sub for lab, sub in _children(tree) if lab == label), None)
        if tree is None:
            return None
    return tree


# ------------------------------------------------------------------------------------------------ certificates


def bls_key(der: bytes) -> bytes:
    if len(der) != len(_BLS_DER_PREFIX) + 96 or not der.startswith(_BLS_DER_PREFIX):
        raise IcError("not a DER-encoded IC BLS key")
    return der[len(_BLS_DER_PREFIX) :]


class CertificateVerifier:
    """Checks certificates against one root key. A delegation that verified once is remembered (they repeat)."""

    def __init__(self, root_key_der: bytes, max_age_s: float = 300.0, now_ns=time.time_ns):
        self.root_key = bls_key(root_key_der)
        self.max_age_s, self.now_ns = max_age_s, now_ns
        self._delegations = {}

    def verify(self, certificate: bytes, canister: Principal):
        """Returns the certificate's hash tree once every check has passed; raises IcError otherwise."""
        try:
            cert = cbor.decode(certificate)
            tree, signature = cert["tree"], cert["signature"]
            delegation = cert.get("delegation")
            key = self.root_key if delegation is None else self._delegated_key(delegation, canister)
            if not bls.verify(key, signature, b"\x0dic-state-root" + tree_hash(tree)):
                raise IcError("certificate signature is not valid")
            certified_at = lookup(tree, [b"time"])
        except (KeyError, IndexError, TypeError, ValueError) as e:
            raise IcError("malformed certificate: %s" % e) from e
        if certified_at is None:
            raise IcError("certificate has no time")
        if self.max_age_s is not None:
            age_s = (self.now_ns() - _uleb(certified_at)) / 1e9
            if not -self.max_age_s < age_s < self.max_age_s:
                raise IcError("certificate is %.0f s away from this computer's clock" % age_s)
        return tree

    def _delegated_key(self, delegation: dict, canister: Principal) -> bytes:
        subnet_id, inner_bytes = delegation["subnet_id"], delegation["certificate"]
        cached = self._delegations.get(inner_bytes)
        if cached is None:
            inner = cbor.decode(inner_bytes)
            if "delegation" in inner:
                raise IcError("a delegation must not itself be delegated")
            if not bls.verify(self.root_key, inner["signature"], b"\x0dic-state-root" + tree_hash(inner["tree"])):
                raise IcError("delegation signature is not valid")
            cached = self._delegations[inner_bytes] = inner["tree"]
        inner_tree = cached
        key = lookup(inner_tree, [b"subnet", subnet_id, b"public_key"])
        if key is None:
            raise IcError("delegation has no key for its subnet")
        sharded = subtree(inner_tree, [b"canister_ranges", subnet_id])  # newer layout: one leaf per shard
        ranges = [sub[1] for _, sub in _children(sharded) if sub[0] == 3] if sharded else []
        legacy = lookup(inner_tree, [b"subnet", subnet_id, b"canister_ranges"])
        if not any(_covers(encoded, canister) for encoded in ranges + ([legacy] if legacy else [])):
            raise IcError("the delegated subnet does not serve canister %s" % canister)
        return bls_key(key)


def _covers(encoded_ranges: bytes, canister: Principal) -> bool:
    return any(low <= canister.raw <= high for low, high in cbor.decode(encoded_ranges))


def _uleb(data: bytes) -> int:
    n = 0
    for i, byte in enumerate(data):
        n |= (byte & 0x7F) << (7 * i)
        if not byte & 0x80:
            return n
    raise IcError("bad LEB128 number")


# ------------------------------------------------------------------------------------------------ the agent


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect could lead to another host: it is answered as the HTTP error it is."""

    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirects)


class Agent:
    """Signed update calls for one identity, against one boundary node or local gateway."""

    def __init__(self, host: str, identity: Identity, root_key_der: bytes, timeout_s: float = 30, poll_s: float = 1, polls: int = 60):
        self.host = host.rstrip("/")
        self.identity = identity
        self.verifier = CertificateVerifier(root_key_der)
        self.timeout_s, self.poll_s, self.polls = timeout_s, poll_s, polls

    def call(self, canister: Principal, method: str, arg: bytes) -> bytes:
        """A replicated, certified call. Also the way to get a certified answer from a query method."""
        content = {
            "request_type": "call",
            "sender": self.identity.principal.raw,
            "canister_id": canister.raw,
            "method_name": method,
            "arg": arg,
            "ingress_expiry": time.time_ns() + INGRESS_EXPIRY_NS,
            "nonce": secrets.token_bytes(16),
        }
        rid = request_id(content)
        status, body = self._post("/api/v3/canister/%s/call" % canister, self._envelope(content, rid))
        certificate = None
        if status == 200:
            answer = cbor.decode(body)
            if answer.get("status") == "non_replicated_rejection":
                raise Rejected(answer.get("reject_code"), answer.get("reject_message"), answer.get("error_code"))
            if answer.get("status") != "replied" or "certificate" not in answer:
                raise IcError("unexpected answer to the call: %r" % answer.get("status"))
            certificate = answer["certificate"]
        elif status != 202:
            raise IcError("the node answered HTTP %d: %s" % (status, body[:300].decode(errors="replace")))
        for _ in range(self.polls + 1):
            if certificate is not None:
                reply = self._reply(self.verifier.verify(certificate, canister), rid)
                if reply is not None:
                    return reply
            time.sleep(self.poll_s)
            certificate = self._read_status(canister, rid)
        raise IcError("the call did not finish in time")

    def _reply(self, tree, rid: bytes):
        def leaf(name):
            return lookup(tree, [b"request_status", rid, name.encode()])

        status = (leaf("status") or b"").decode()
        if status == "replied":
            return leaf("reply")
        if status == "rejected":
            raise Rejected(_uleb(leaf("reject_code") or b"\x00"), (leaf("reject_message") or b"").decode(), (leaf("error_code") or b"").decode() or None)
        if status == "done":
            raise IcError("the reply is no longer available")
        return None  # received or processing: poll again

    def _read_status(self, canister: Principal, rid: bytes) -> bytes:
        content = {
            "request_type": "read_state",
            "sender": self.identity.principal.raw,
            "paths": [[b"request_status", rid]],
            "ingress_expiry": time.time_ns() + INGRESS_EXPIRY_NS,
        }
        envelope = self._envelope(content, request_id(content))
        for version in ("v3", "v2"):
            status, body = self._post("/api/%s/canister/%s/read_state" % (version, canister), envelope)
            if status == 200:
                return cbor.decode(body)["certificate"]
            if status != 404:
                raise IcError("read_state answered HTTP %d" % status)
        raise IcError("the node has no read_state endpoint")

    def _envelope(self, content: dict, rid: bytes) -> bytes:
        return cbor.encode({
            "content": content,
            "sender_pubkey": self.identity.der_public_key,
            "sender_sig": self.identity.sign(b"\x0aic-request" + rid),
        })

    def _post(self, path: str, body: bytes):
        request = urllib.request.Request(self.host + path, data=body, method="POST", headers={"Content-Type": "application/cbor"})
        try:
            with _OPENER.open(request, timeout=self.timeout_s) as response:
                return response.status, response.read(8 << 20)
        except urllib.error.HTTPError as e:
            return e.code, e.read(8 << 20)
        except (urllib.error.URLError, OSError) as e:
            raise IcError("cannot reach %s: %s" % (self.host, e)) from e
