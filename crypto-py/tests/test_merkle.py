import pytest

from ipp_crypto import merkle
from ipp_crypto.merkle import IncrementalTree, empty_roots, node, path, root_from_path
from ipp_crypto.poseidon2 import poseidon2_hash


def test_root_from_path_matches_noir(noir):
    fields = noir["in"]["fields"]
    assert root_from_path(fields[0], noir["in"]["index_24"], noir["in"]["path_24"]) == noir["out"]["root_24"]
    assert root_from_path(fields[1], noir["in"]["index_16"], noir["in"]["path_16"]) == noir["out"]["root_16"]


def test_node_is_the_hash_of_two():
    assert node(5, 6) == poseidon2_hash([5, 6], 2)


def naive_root(leaves, depth):
    level = list(leaves) + [0] * ((1 << depth) - len(leaves))
    while len(level) > 1:
        level = [node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


@pytest.mark.parametrize("count", range(8))
def test_incremental_root_equals_the_full_tree(count):
    leaves = [100 + i for i in range(count)]
    tree = IncrementalTree(3)
    for expected_index, leaf in enumerate(leaves):
        assert tree.insert(leaf) == expected_index
    assert tree.root() == naive_root(leaves, 3) == merkle.root(leaves, 3)


def test_empty_tree_root():
    assert IncrementalTree(24).root() == empty_roots(24)[24]


def test_every_path_leads_to_the_root():
    leaves = [7, 8, 9, 10, 11]
    expected = merkle.root(leaves, 4)
    for index, leaf in enumerate(leaves):
        assert root_from_path(leaf, index, path(leaves, index, 4)) == expected


def test_path_has_the_document_tree_depth_by_default():
    assert len(path([1, 2, 3], 2)) == 24


def test_last_slot_stays_empty():
    tree = IncrementalTree(2)
    for leaf in (1, 2, 3):
        tree.insert(leaf)
    with pytest.raises(ValueError):
        tree.insert(4)


def test_frontier_round_trip_continues_the_same_tree():
    tree = IncrementalTree(24)
    for leaf in range(1, 6):
        tree.insert(leaf)
    data = tree.to_bytes()
    assert len(data) == 1 + 8 + 24 * 32
    restored = IncrementalTree.from_bytes(data)
    assert (restored.size, restored.root()) == (5, tree.root())
    tree.insert(99)
    restored.insert(99)
    assert restored.root() == tree.root()
    assert restored.to_bytes() == tree.to_bytes()


@pytest.mark.parametrize("data", [b"", b"\x18" + bytes(8), bytes([2]) + (4).to_bytes(8, "big") + bytes(64)])
def test_malformed_frontier_is_rejected(data):
    with pytest.raises(ValueError):
        IncrementalTree.from_bytes(data)


def test_bad_path_arguments_are_rejected():
    with pytest.raises(ValueError):
        path([1, 2], 2)
    with pytest.raises(ValueError):
        root_from_path(1, 4, [0, 0])
