"""The committed fixtures (and the expected values in them) are what the current code writes; and the vendored
ipp_crypto is an unchanged copy of crypto-py/ipp_crypto."""
import filecmp
import os
import unittest

from tests import make_fixtures

HERE = os.path.dirname(os.path.abspath(__file__))
VENDORED = os.path.join(HERE, "..", "src", "ipp_crypto")
UPSTREAM = os.path.join(HERE, "..", "..", "..", "crypto-py", "ipp_crypto")


class Fixtures(unittest.TestCase):
    def test_fixtures_are_current(self):
        for name, text in make_fixtures.build().items():
            with open(os.path.join(make_fixtures.HERE, name)) as f:
                self.assertEqual(f.read(), text, "%s is out of date: run python3 -m tests.make_fixtures" % name)

    def test_ipp_crypto_is_vendored_unchanged(self):
        if not os.path.isdir(UPSTREAM):
            self.skipTest("crypto-py/ipp_crypto not in this checkout")
        names = sorted(n for n in os.listdir(UPSTREAM) if n.endswith(".py"))
        self.assertEqual(sorted(n for n in os.listdir(VENDORED) if n.endswith(".py")), names)
        match, mismatch, errors = filecmp.cmpfiles(UPSTREAM, VENDORED, names, shallow=False)
        self.assertEqual((mismatch, errors), ([], []), "copy crypto-py/ipp_crypto/*.py to registry/src/ipp_crypto")


if __name__ == "__main__":
    unittest.main()
