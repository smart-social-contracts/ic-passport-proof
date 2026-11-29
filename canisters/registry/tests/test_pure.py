"""Unit tests of the pure modules: protocol identifiers, dates, DER and base64, Candid, proposals, the tree."""
import base64
import hashlib
import json
import unittest

from ipp_crypto import csca, merkle, request
from ipp_registry import candid_raw, countries, crypto_api, dates, der, proposals, protocol as P, tree
from tests import helpers as H

# Known-answer vector, also checked by canisters/pocketic_tests/src/protocol.rs (an independent implementation).
KAT_REGISTRY = bytes.fromhex("00000000000000010101")
KAT_REQUESTER = bytes([2]) * 29
KAT_NONCE = bytes(range(32))
KAT_SCOPE_ID = "00ca30540cced81b55256e0ff6d11d3f12b65330daba7e8031e41d4dc034a36f"
KAT_QUERY_HASH = "2fde298f3948f5f2e5611a1a83373e2630807ba6200dcf12ec73d62386b72250"
KAT_BINDING = "fe0661fd9fc4f72b0630d29aba5a481e71065e546caf4e34c8f829a4867df8d9"


class Protocol(unittest.TestCase):
    def test_known_answers(self):
        sid = P.scope_id(KAT_REGISTRY, KAT_REQUESTER, "age-check")
        self.assertEqual(P.u256be(sid).hex(), KAT_SCOPE_ID)
        qh = P.query_hash(3, 18)
        self.assertEqual(qh.hex(), KAT_QUERY_HASH)
        b = P.binding(KAT_REGISTRY, 7, KAT_NONCE, sid, KAT_REQUESTER, 1795953900000000000, qh)
        self.assertEqual(b.hex(), KAT_BINDING)
        self.assertEqual(P.aa_challenge(b), b[:8])
        hi, lo = P.binding_halves(b)
        self.assertLess(hi, 1 << 128)
        self.assertEqual(P.u256be(hi)[16:] + P.u256be(lo)[16:], b)

    def test_ipp_crypto_vector(self):
        # crypto-py/tests/test_request.py: the cross-language vector of ipp_crypto
        reg, req = bytes.fromhex("00000000015000010101"), bytes.fromhex("00000000015000020101")
        sid = P.scope_id(reg, req, "members/2026")
        self.assertEqual(sid, 0x00D3CFBB52BEFDE00A05F17060FA6C7EE656EAC010C03BE32BA5FFDC6C769AFA)
        qh = P.query_hash(7, 18)
        self.assertEqual(qh.hex(), "4d4e14d33568c18fb07e1a062e26a45f921de6ee9237ff97197fa66fd9e7ac61")
        b = P.binding(reg, 42, bytes(range(32)), sid, req, 1795000000000000000, qh)
        self.assertEqual(b.hex(), "750de5552777822f4ff4bdc641c964fbc39dd27a7657298814f362248df2c3cd")

    def test_definitions(self):
        # spelled out once more from the protocol text
        reg, req = KAT_REGISTRY, KAT_REQUESTER
        lp = lambda b: len(b).to_bytes(4, "big") + b
        h = hashlib.sha256(b"ipp/v1/scope" + lp(reg) + lp(req) + lp(b"age-check")).digest()
        self.assertEqual(P.scope_id(reg, req, "age-check"), int.from_bytes(h[:31], "big"))
        self.assertLess(P.field31(b"\xff" * 32), P.R)

    def test_parse_words(self):
        self.assertEqual(P.named_inputs("reg_dg_sha256", H.words(1, 2)), {"comm_2": 1, "leaf": 2})
        self.assertEqual(P.named_inputs("reg_dg_sha1_sa_sha256", H.words(1, 2)), {"comm_2": 1, "leaf": 2})
        for bad in (H.words(1), H.words(1, 2, 3), H.words(1)[:-1] + H.words(2), P.u256be(P.R) + H.words(1)):
            with self.assertRaises(ValueError):
                P.named_inputs("reg_dg_sha256", bad)
        with self.assertRaises(ValueError):
            P.named_inputs("unknown_x", H.words(1, 2))

    def test_nationality(self):
        self.assertIsNone(P.nationality_text(H.nat_word("D<<")))
        self.assertEqual(P.nationality_text(H.nat_word("DEU")), "DEU")
        self.assertEqual(P.nationality_text(H.nat_word("NLD")), "NLD")
        self.assertIsNone(P.nationality_text(H.nat_word("nld")))
        self.assertIsNone(P.nationality_text(1 << 24))
        self.assertIsNone(P.nationality_text(0))

    def test_circuit_ids(self):
        self.assertTrue(P.valid_circuit_id("request_aa_rsa2048"))
        for bad in ("", "Request", "a-b", "a" * 65, 7):
            self.assertFalse(P.valid_circuit_id(bad))

    def test_principal_text(self):
        # the management canister, the anonymous principal, and two NNS canisters
        for raw, text in ((b"", "aaaaa-aa"), (b"\x04", "2vxsx-fae"),
                          (bytes.fromhex("00000000000000010101"), "rrkah-fqaaa-aaaaa-aaaaq-cai"),
                          (bytes.fromhex("00000000000000020101"), "ryjl3-tyaaa-aaaaa-aaaba-cai")):
            self.assertEqual(P.principal_text(raw), text)


class Dates(unittest.TestCase):
    def test_round_trip(self):
        for day in range(-25567, 200000, 37):  # from 1900-01-01
            self.assertEqual(dates.day_of_yyyymmdd(dates.yyyymmdd_of_day(day)), day)
        self.assertEqual(dates.yyyymmdd_of_day(dates.utc_day(H.T0)), 20261129)
        self.assertEqual(dates.day_of_yyyymmdd(19700101), 0)

    def test_invalid(self):
        for bad in (20260230, 20261301, 20261100, 20250229, 18991231, 0, 99999999):
            self.assertIsNone(dates.day_of_yyyymmdd(bad))
        self.assertIsNotNone(dates.day_of_yyyymmdd(20240229))

    def test_rfc3339(self):
        self.assertTrue(dates.valid_rfc3339_utc("2026-11-29T00:00:00Z"))
        for bad in ("2026-11-29T00:00:00", "2026-11-29 00:00:00Z", "2026-02-30T00:00:00Z", "2026-11-29T24:00:00Z",
                    "2026-11-29T00:00:00+00:00", 20261129, "2026-1x-29T00:00:00Z"):
            self.assertFalse(dates.valid_rfc3339_utc(bad), bad)


class Der(unittest.TestCase):
    def test_base64_strict(self):
        for raw in (b"", b"a", b"ab", b"abc", bytes(range(256))):
            self.assertEqual(der.b64decode_strict(base64.b64encode(raw).decode()), raw)
        for bad in ("QQ", "QQ=", "Q===", "QR==", "QUJD\n", "QU*D", "QUJD====", "QQ==QQ=="):
            with self.assertRaises(ValueError, msg=bad):
                der.b64decode_strict(bad)

    def test_certificate(self):
        n = H.synthetic_rsa_modulus(b"t", 4096)
        c = der.parse_certificate(H.synthetic_cert("DE", 5, not_after="20351231235959Z", key=n))
        self.assertEqual(c["country"], "DE")
        self.assertEqual(c["not_after"], 20351231)
        self.assertEqual(c["not_after_unix"], 2082758399)
        self.assertEqual(c["not_before"], 20250101)
        self.assertEqual((c["key_kind"], c["public_key"], c["rsa_exponent"]), ("rsa", n.to_bytes(512, "big"), 65537))
        self.assertEqual(der.parse_certificate(H.synthetic_cert("DE", exponent=3))["rsa_exponent"], 3)
        xy = bytes(range(64))
        c = der.parse_certificate(H.synthetic_cert("NL", 6, kind="ec", key=xy))
        self.assertEqual((c["key_kind"], c["public_key"], c["rsa_exponent"]), ("ec", xy, None))

    def test_times(self):
        self.assertEqual(der._parse_time(0x17, b"360101000000Z"), (20360101, 2082758400))
        self.assertEqual(der._parse_time(0x17, b"491231235959Z")[0], 20491231)
        self.assertEqual(der._parse_time(0x17, b"500101000000Z")[0], 19500101)
        self.assertEqual(der._parse_time(0x18, b"99991231235959Z")[0], 99991231)
        for tag, raw in ((0x17, b"360101000000"), (0x18, b"360101000000Z"), (0x17, b"361301000000Z"),
                         (0x17, b"360101250000Z"), (0x18, b"2036010100000+Z"), (0x04, b"360101000000Z")):
            with self.assertRaises(ValueError):
                der._parse_time(tag, raw)

    def test_far_future_not_after_is_clamped_in_the_leaf(self):
        self.assertEqual(crypto_api.csca_leaf("DEU", b"\x01" * 64, 1 << 40, 5),
                         csca.csca_leaf("DEU", b"\x01" * 64, (1 << 32) - 1, 5))

    def test_certificate_without_country(self):
        self.assertIsNone(der.parse_certificate(H.synthetic_cert(None))["country"])

    def test_rejects_malformed(self):
        good = H.synthetic_cert()
        for bad in (b"", good[:-1], good + b"\x00", b"\x31" + good[1:], b"\x30\x80" + good[2:],
                    b"\x30\x81\x05" + b"\x00" * 5):
            with self.assertRaises(ValueError):
                der.parse_certificate(bad)


class Candid(unittest.TestCase):
    # Bytes as the Rust candid crate encodes them (captured from the verifier and the management canister).
    OK = bytes.fromhex("4449444c016b02bc8a017f c5fed201 71 010000".replace(" ", ""))

    def test_verify_args(self):
        b = candid_raw.encode_verify_args("request_noaa", b"\x01\x02", b"\x03")
        self.assertEqual(b, b"DIDL\x01\x6d\x7b\x03\x71\x00\x00\x0crequest_noaa\x02\x01\x02\x01\x03")

    def test_unit_result(self):
        self.assertEqual(candid_raw.decode_unit_result_reply(self.OK), (True, None))
        err = bytes.fromhex("4449444c016b02bc8a017fc5fed2017101000103") + b"bad"
        self.assertEqual(candid_raw.decode_unit_result_reply(err), (False, "bad"))
        for bad in (b"", b"DIDL", self.OK[:-1] + b"\x05", b"DIDL\x00\x01\x71\x00", b"XIDL" + self.OK[4:]):
            with self.assertRaises(ValueError):
                candid_raw.decode_unit_result_reply(bad)

    def test_blob(self):
        self.assertEqual(candid_raw.decode_blob_reply(b"DIDL\x01\x6d\x7b\x01\x00\x03abc"), b"abc")
        with self.assertRaises(ValueError):
            candid_raw.decode_blob_reply(b"DIDL\x00\x01\x71\x03abc")

    def test_hash(self):
        self.assertEqual(candid_raw.idl_hash("Ok"), 17724)
        self.assertEqual(candid_raw.idl_hash("Err"), 3456837)

    def test_first_nat64_argument(self):
        # (nat64, vec Proof) as the Rust candid crate lays it out: vec nat8, the record (fields by hash), vec record
        fields = sorted((candid_raw.idl_hash(n), t) for n, t in
                        (("circuit_id", b"\x71"), ("proof", b"\x00"), ("public_inputs", b"\x00")))
        record = b"\x6c\x03" + b"".join(candid_raw.leb(h) + t for h, t in fields)
        header = b"DIDL" + b"\x03\x6d\x7b" + record + b"\x6d\x01" + b"\x02\x78\x02"
        data = header + (1234567).to_bytes(8, "little") + b"\x00"  # no proofs
        self.assertEqual(candid_raw.first_nat64_arg(data), 1234567)
        self.assertEqual(candid_raw.first_nat64_arg(b"DIDL\x00\x01\x78" + (5).to_bytes(8, "little")), 5)

    def test_first_argument_that_is_not_a_nat64_is_not_read(self):
        for data in (b"", b"DIDL", b"DIDL\x00\x00", b"DIDL\x00\x01\x71\x01a", b"DIDL\x00\x01\x78" + b"\x01" * 7,
                     b"DIDL\x01\x7f\x01\x00", b"XIDL\x00\x01\x78" + b"\x00" * 8):
            self.assertIsNone(candid_raw.first_nat64_arg(data), data)


class Proposals(unittest.TestCase):
    def parse(self, text, test_mode=True):
        return proposals.parse(text, test_mode, dates.utc_day(H.T0))

    def test_generator_output_is_accepted(self):
        d1, d2 = H.synthetic_cert("DE", 1), H.synthetic_cert("UT", 2)
        t = H.proposal_text(add=[(d1, "DE", H.SOURCE_URL), (d2, "UT", "synthetic")],
                            remove=[("cd" * 32, "expired on 2026-01-01")])
        p = self.parse(t)
        self.assertEqual([(a["country"], a["issuing_states"]) for a in p["add"]], [("DE", ["DEU"]), ("UT", ["UTO"])])
        self.assertEqual(p["add"][0]["sha256"], hashlib.sha256(d1).digest())
        self.assertEqual(p["remove"][0]["sha256"], bytes.fromhex("cd" * 32))
        self.assertEqual(p["sha256"], hashlib.sha256(t.encode()).digest())
        self.parse(t.rstrip("\n"))  # without the final newline too

    def test_canonical_form_required(self):
        d = H.synthetic_cert("DE")
        t = H.proposal_text(add=[(d, "DE", "synthetic")])
        obj = json.loads(t)
        for variant in (json.dumps(obj), json.dumps(obj, indent=1), t + "\n", " " + t,
                        t.replace('"format"', '"format":"x","format"', 1),
                        json.dumps(obj, separators=(",", ":"), ensure_ascii=False).replace("ü", "ü")):
            if variant.rstrip("\n") == t.rstrip("\n"):
                continue
            with self.assertRaises(proposals.ProposalError, msg=variant[:60]):
                self.parse(variant)

    def test_non_ascii_is_escaped_like_python(self):
        src = [{"url": H.SOURCE_URL, "sha256": "ab" * 32, "signer_subject": "CN=Bundesamt für \U0001F600\x7f"}]
        t = H.proposal_text(add=[(H.synthetic_cert("DE"), "DE", H.SOURCE_URL)], sources=src)
        self.assertIn("\\u00fc", t)
        self.parse(t)
        self.assertEqual(proposals.canonical_json(json.loads(t)), t.rstrip("\n"))

    def test_synthetic_needs_test_mode(self):
        t = H.proposal_text(add=[(H.synthetic_cert("DE"), "DE", "synthetic")])
        self.parse(t, test_mode=True)
        with self.assertRaisesRegex(proposals.ProposalError, "unknown country"):
            self.parse(H.proposal_text(add=[(H.synthetic_cert("QQ"), "QQ", H.SOURCE_URL)]), test_mode=False)
        with self.assertRaisesRegex(proposals.ProposalError, "synthetic"):
            self.parse(t, test_mode=False)

    def test_rejections(self):
        d = H.synthetic_cert("DE")
        good = json.loads(H.proposal_text(add=[(d, "DE", H.SOURCE_URL)]))

        def mutate(f):
            p = json.loads(json.dumps(good))
            f(p)
            return json.dumps(p, separators=(",", ":"))

        cases = {
            "format": lambda p: p.update(format="ipp-csca-proposal/2"),
            "created_at": lambda p: p.update(created_at="yesterday"),
            "extra key": lambda p: p.update(extra=""),
            "missing key": lambda p: p.pop("remove"),
            "empty": lambda p: (p.update(add=[]), p.update(remove=[])),
            "source not listed": lambda p: p["add"][0].update(source="https://elsewhere.invalid/"),
            "file source": lambda p: p["sources"][0].update(url="file:///tmp/list.ml"),
            "dup source": lambda p: p["sources"].append(dict(p["sources"][0])),
            "bad sha": lambda p: p["sources"][0].update(sha256="AB" * 32),
            "empty subject": lambda p: p["sources"][0].update(signer_subject=""),
            "country case": lambda p: p["add"][0].update(country="de"),
            "country mismatch": lambda p: p["add"][0].update(country="FR"),
            "bad base64": lambda p: p["add"][0].update(der_b64=p["add"][0]["der_b64"][:-1] + "!"),
            "not a cert": lambda p: p["add"][0].update(der_b64=H.b64(b"\x30\x03\x02\x01\x01" * 20)),
            "dup add": lambda p: p["add"].append(dict(p["add"][0])),
            "add and remove": lambda p: p["remove"].append({"cert_sha256": H.cert_sha(d), "reason": "x"}),
            "dup remove": lambda p: p["remove"].extend([{"cert_sha256": "ef" * 32, "reason": "x"}] * 2),
            "bad remove sha": lambda p: p["remove"].append({"cert_sha256": "ef" * 31, "reason": "x"}),
            "empty reason": lambda p: p["remove"].append({"cert_sha256": "ef" * 32, "reason": ""}),
            "number": lambda p: p.update(created_at=1),
            "list type": lambda p: p.update(add={}),
        }
        for name, f in cases.items():
            with self.assertRaises(proposals.ProposalError, msg=name):
                self.parse(mutate(f))

    def test_rsa_exponent_must_be_3_or_65537(self):
        for e in (5, 17, 122125):
            with self.assertRaisesRegex(proposals.ProposalError, "RSA exponent is %d" % e):
                self.parse(H.proposal_text(add=[(H.synthetic_cert("DE", exponent=e), "DE", "synthetic")]))
        self.parse(H.proposal_text(add=[(H.synthetic_cert("DE", exponent=65537), "DE", "synthetic")]))
        self.parse(H.proposal_text(add=[(H.synthetic_cert("DE", exponent=3), "DE", "synthetic")]))
        self.parse(H.proposal_text(add=[(H.synthetic_cert("DE", kind="ec"), "DE", "synthetic")]))

    def test_expired_and_no_country(self):
        old = H.synthetic_cert("DE", not_after="20261128000000Z")
        with self.assertRaisesRegex(proposals.ProposalError, "expired"):
            self.parse(H.proposal_text(add=[(old, "DE", "synthetic")]))
        nocountry = H.synthetic_cert(None)
        with self.assertRaisesRegex(proposals.ProposalError, "country"):
            self.parse(H.proposal_text(add=[(nocountry, "DE", "synthetic")]))

    def test_not_json(self):
        for bad in ("", "{", "[]", "null", "x" * 10):
            with self.assertRaises(proposals.ProposalError):
                self.parse(bad)


class Tree(unittest.TestCase):
    def test_incremental_matches_ipp_crypto(self):
        s = tree.empty_state()
        leaves = []
        self.assertEqual(tree.root_of(s), merkle.root([], 24))
        for i in range(1, 12):
            leaf = H.word_seed("l%d" % i)
            index, root = tree.append(s, leaf)
            leaves.append(leaf)
            self.assertEqual(index, i - 1)
            self.assertEqual(root, merkle.root(leaves, 24))
            self.assertEqual(tree.root_of(s), root)
            self.assertEqual(tree.size_of(s), i)
        for i in (0, 1, 7, 10):  # the phone's path, from the leaves alone
            self.assertEqual(merkle.root_from_path(leaves[i], i, merkle.path(leaves, i)), tree.root_of(s))

    def test_recent_roots_bounded(self):
        s = tree.empty_state()
        for i in range(70):
            tree.append(s, i + 1)
        self.assertEqual(len(s["roots"]), tree.RECENT_ROOTS)
        self.assertEqual(tree.size_of(s), 70)

    def test_csca_tree(self):
        self.assertEqual(crypto_api.csca_tree_root([2, 5, 9]), csca.csca_root([2, 5, 9]))


class Countries(unittest.TestCase):
    def test_codes(self):
        self.assertEqual(countries.mrz_country("DE"), "DEU")
        self.assertEqual(countries.mrz_country("GB"), "GBR")
        self.assertEqual(countries.mrz_country("KS"), "RKS")
        self.assertEqual(countries.mrz_country("EU"), "EUE")
        self.assertEqual(countries.mrz_country("UT", test_mode=True), "UTO")
        self.assertIsNone(countries.mrz_country("ZZ"))
        self.assertEqual(crypto_api.issuing_states("NL"), ["NLD"])
        with self.assertRaises(ValueError):
            crypto_api.issuing_states("QQ")

    def test_agrees_with_the_phase0_coverage_matrix(self):
        import csv
        import os
        path = os.path.join(os.path.dirname(__file__), "../../../docs/phase0/coverage-matrix.csv")
        if not os.path.exists(path):
            self.skipTest("docs/phase0/coverage-matrix.csv not found")
        with open(path) as f:
            rows = list(csv.DictReader(f))
        for row in rows:
            if row["alpha3"] and row["country"] not in ("EU", "UN", "XO", "KS"):
                self.assertEqual(countries.mrz_country(row["country"]), row["alpha3"], row["country"])


if __name__ == "__main__":
    unittest.main()
