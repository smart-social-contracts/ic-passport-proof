"""The Poseidon2-based values the registry computes, from `ipp_crypto` (vendored unchanged from crypto-py/ into
registry/src/ipp_crypto; scripts/test.sh fails if the copy differs).

The rest of the registry uses only the names below, so a change of the crypto library is a change here.
"""
from ipp_crypto import csca, merkle

from . import countries

IMPL = "ipp_crypto: Poseidon2 (noir-lang/poseidon v0.3.0), document tree depth 24, CSCA tree depth 16"

DOC_TREE_DEPTH = merkle.DOCUMENT_TREE_DEPTH
CSCA_TREE_DEPTH = merkle.CSCA_TREE_DEPTH
# Value of an empty position. The request circuit computes its leaf as a hash of the opening it knows, so it cannot
# claim an empty position; the registry also refuses a zero leaf at registration.
EMPTY_LEAF = 0
MAX_UNIX_U32 = (1 << 32) - 1

IncrementalTree = merkle.IncrementalTree
node_hash = merkle.node
empty_roots = merkle.empty_roots


def issuing_states(certificate_country, test_mode=False):
    """The issuing-state codes of the leaves of a CSCA certificate with this country (C): today exactly one.

    ipp_crypto.countries.issuing_state, and Utopia (UT -> UTO, ICAO's specimen state) in test mode only. Raises
    ValueError for an unknown country. A list, because one certificate may later need a leaf per code.
    """
    code = countries.mrz_country(certificate_country, test_mode)
    if code is None:
        raise ValueError("no MRZ code known for certificate country %r" % (certificate_country,))
    return [code]


def leaf_permutations(public_key):
    """Poseidon2 permutations one csca_leaf costs (rate 3): for the instruction budget."""
    return (5 + (len(public_key) + 30) // 31 + 2) // 3


def csca_fingerprint(der):
    return csca.csca_fingerprint(der)


def csca_leaf(country3, public_key, not_after_unix, fingerprint):
    """The trust-anchor leaf. A notAfter beyond 2106 (u32) is stored as 2^32 - 1; the circuits do not read it."""
    return csca.csca_leaf(country3, public_key, min(not_after_unix, MAX_UNIX_U32), fingerprint)


def csca_tree_root(ordered_leaves):
    """Root of the depth-16 CSCA tree with these leaves at indices 0.. (the registry's order: as added)."""
    return csca.csca_root(ordered_leaves)
