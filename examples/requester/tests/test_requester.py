"""Unit tests of the requester's IC client. The end-to-end test (e2e/run.sh) runs it against a local IC.

    python3 -m unittest discover -s tests      (from examples/requester, with requirements.txt installed)
"""
import hashlib
import pathlib
import tempfile
import unittest

from ipp_requester import agent as ic
from ipp_requester import bls, candid, cbor
from ipp_requester.principal import Principal
from ipp_requester.registry import NAMES, REQUEST_SPEC

REPO = pathlib.Path(__file__).resolve().parents[3]


class RequestIds(unittest.TestCase):
    def test_interface_specification_example(self):
        content = {
            "request_type": "call",
            "sender": b"\x04",
            "ingress_expiry": 1685570400000000000,
            "canister_id": bytes.fromhex("00000000000004D2"),
            "method_name": "hello",
            "arg": bytes.fromhex("4449444c00fd2a"),
        }
        self.assertEqual(ic.request_id(content).hex(), "1d1091364d6bb8a6c16b203ee75467d59ead468f523eb058880ae8ec80e2b101")

    def test_arrays_hash_their_elements(self):
        a, b = b"\x01", b"\x02"
        inner = hashlib.sha256(hashlib.sha256(a).digest() + hashlib.sha256(b).digest()).digest()
        expected = hashlib.sha256(hashlib.sha256(b"paths").digest() + inner).digest()
        self.assertEqual(ic.request_id({"paths": [a, b]}), expected)


class Principals(unittest.TestCase):
    def test_text_form(self):
        for raw, text in ((b"\x04", "2vxsx-fae"), (b"", "aaaaa-aa"), (bytes.fromhex("00000000000000020101"), "ryjl3-tyaaa-aaaaa-aaaba-cai")):
            self.assertEqual(Principal(raw).to_text(), text)
            self.assertEqual(Principal.from_text(text).raw, raw)
        with self.assertRaises(ValueError):
            Principal.from_text("ryjl3-tyaaa-aaaaa-aaaba-caj")

    def test_identity_principal_is_self_authenticating(self):
        with tempfile.TemporaryDirectory() as d:
            path = d + "/id.pem"
            identity = ic.Identity.load_or_create(path)
            self.assertEqual(identity.principal.raw, hashlib.sha224(identity.der_public_key).digest() + b"\x02")
            self.assertEqual(ic.Identity.load_or_create(path).principal, identity.principal, "the key is kept")
            self.assertEqual(pathlib.Path(path).stat().st_mode & 0o077, 0, "nobody else may read the key")


class Codecs(unittest.TestCase):
    def test_cbor_round_trip(self):
        value = {"content": {"a": [1, 2, 255, 65536, 2**40], "b": b"\x00" * 30, "c": "text"}}
        self.assertEqual(cbor.decode(cbor.encode(value)), value)
        self.assertEqual(cbor.decode(bytes.fromhex("d9d9f7a0")), {}, "the self-describe tag is skipped")
        self.assertEqual(cbor.decode(bytes.fromhex("bf61619f0102ffff")), {"a": [1, 2]}, "indefinite lengths, as replicas send")
        for bad in (b"\x5b\xff\xff\xff\xff\xff\xff\xff\xff", b"\x9f", b"\x82\x01", b"\xa1\x80\x01", b"\xff", b"\xbf\x61\x61\xff", b"\x5f\xff"):
            with self.assertRaises(cbor.CborError):
                cbor.decode(bad)

    def test_candid_request_spec(self):
        spec = {"scope": "test", "mask": 15, "min_age": 18, "expires_at_ns": 2**62}
        encoded = candid.encode([(REQUEST_SPEC, spec)])
        self.assertTrue(encoded.startswith(b"DIDL\x01\x6c\x04"))
        self.assertEqual(candid.decode(encoded, ("scope", "mask", "min_age", "expires_at_ns")), [spec])

    def test_candid_variant_and_opt(self):
        # (variant { Ok : nat64; Err : text }) with Ok = 7, and (opt record { status : variant {...}; ... }) = null
        ok = b"DIDL\x01\x6b\x02" + candid.leb128(candid.idl_hash("Ok")) + b"\x78" + candid.leb128(candid.idl_hash("Err")) + b"\x71"
        ok += b"\x01\x00" + (b"\x00" if candid.idl_hash("Ok") < candid.idl_hash("Err") else b"\x01") + (7).to_bytes(8, "little")
        self.assertEqual(candid.decode(ok, NAMES), [("Ok", 7)])
        self.assertEqual(candid.decode(b"DIDL\x01\x6e\x78\x01\x00\x00", NAMES), [None])
        with self.assertRaises(candid.CandidError):
            candid.decode(b"DIDL\x01\x6e\x78\x01\x00\x02")


class Certificates(unittest.TestCase):
    """A real IC mainnet certificate (2022) with a delegation: the hash tree, the delegation, the canister range and
    both BLS signatures. The same file the app's CertificateVerifierTest reads."""

    certificate = bytes.fromhex((REPO / "app/core/src/test/resources/mainnet-certificate-2022.hex").read_text().strip())
    canister = Principal.from_text("ivg37-qiaaa-aaaab-aaaga-cai")

    def verifier(self):
        return ic.CertificateVerifier(ic.MAINNET_ROOT_KEY, max_age_s=None)

    def test_verifies_a_real_mainnet_certificate(self):
        tree = self.verifier().verify(self.certificate, self.canister)
        self.assertEqual(ic._uleb(ic.lookup(tree, [b"time"])) // 10**6, 1645601880652)

    def test_refuses_a_canister_outside_the_delegation(self):
        with self.assertRaises(ic.IcError):
            self.verifier().verify(self.certificate, Principal(bytes.fromhex("00000000003000020101")))

    def test_refuses_an_old_certificate(self):
        with self.assertRaises(ic.IcError):
            ic.CertificateVerifier(ic.MAINNET_ROOT_KEY).verify(self.certificate, self.canister)

    def test_refuses_changes(self):
        # A changed signature byte, and a changed byte near the end (in the delegation's signature).
        for index in (len(self.certificate) // 2, len(self.certificate) - 5):
            tampered = bytearray(self.certificate)
            tampered[index] ^= 1
            with self.assertRaises(ic.IcError):
                self.verifier().verify(bytes(tampered), self.canister)

    def test_hash_to_curve_vector(self):
        # RFC 9380, appendix J.9.1 (BLS12381G1_XMD:SHA-256_SSWU_RO_), msg = "".
        from py_ecc.optimized_bls12_381 import normalize

        x, y = normalize(bls.hash_to_g1(b"", b"QUUX-V01-CS02-with-BLS12381G1_XMD:SHA-256_SSWU_RO_"))
        self.assertEqual(int(x), 0x052926ADD2207B76CA4FA57A8734416C8DC95E24501772C814278700EED6D1E4E8CF62D9C09DB0FAC349612B759E79A1)
        self.assertEqual(int(y), 0x08BA738453BFED09CB546DBB0783DBB3A5F1F566ED67BB6BE0E8C67E2E81A4CC68EE29813BB7994998F3EAE0C9C6A265)


if __name__ == "__main__":
    unittest.main()
