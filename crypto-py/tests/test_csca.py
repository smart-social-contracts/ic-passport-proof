import hashlib

from ipp_crypto import csca, merkle


def test_leaf_matches_noir(noir):
    i, o = noir["in"], noir["out"]
    args = (i["country"], i["csca_expiry"], i["csca_fingerprint"])
    assert csca.csca_leaf(args[0], i["rsa_4096_key"], args[1], args[2]) == o["csca_leaf_rsa_4096"]
    assert csca.csca_leaf(args[0], i["p384_key"], args[1], args[2]) == o["csca_leaf_p384"]


def test_fingerprint_is_the_truncated_sha256_of_the_certificate():
    der = b"0\x03\x02\x01\x01"
    assert csca.csca_fingerprint(der) == int.from_bytes(hashlib.sha256(der).digest()[:31], "big")


def test_root_and_path_use_depth_16():
    leaves = [csca.csca_leaf("UTO", bytes([i]) * 96, 2051222400, i) for i in range(1, 4)]
    root = csca.csca_root(leaves)
    for index, leaf in enumerate(leaves):
        siblings = csca.csca_path(leaves, index)
        assert len(siblings) == 16
        assert merkle.root_from_path(leaf, index, siblings) == root
