"""Binary Poseidon2 Merkle trees: the registry's document tree and the CSCA trust-anchor tree.

A node is Poseidon2::hash([left, right], 2) and an empty leaf is 0, as in `compute_merkle_root` of the circuits.
Leaves fill the tree from index 0.
"""
from ipp_crypto.poseidon2 import check_field, poseidon2_hash

DOCUMENT_TREE_DEPTH = 24
CSCA_TREE_DEPTH = 16


def node(left, right):
    return poseidon2_hash([left, right])


def empty_roots(depth):
    """Roots of the empty subtrees of height 0 (the empty leaf) to `depth`."""
    roots = [0]
    for _ in range(depth):
        roots.append(node(roots[-1], roots[-1]))
    return roots


class IncrementalTree:
    """An append-only tree that keeps one node per level (the frontier) instead of its leaves.

    This is all the registry stores of the document tree: `insert` and `root` cost `depth` hashes each.
    """

    def __init__(self, depth=DOCUMENT_TREE_DEPTH):
        self.depth = depth
        # The last slot stays empty (as in the Ethereum deposit contract): a frontier cannot describe a full tree.
        self.capacity = (1 << depth) - 1
        self.size = 0
        # frontier[h] is the root of the last full subtree of height h that still waits for its right sibling
        self.frontier = [0] * depth
        self._empty = empty_roots(depth)

    def insert(self, leaf):
        """Append a leaf and return its index."""
        if self.size == self.capacity:
            raise ValueError("the tree is full")
        index = self.size
        current = check_field(leaf)
        for height in range(self.depth):
            if (index >> height) & 1 == 0:
                self.frontier[height] = current
                break
            current = node(self.frontier[height], current)
        self.size += 1
        return index

    def root(self):
        current = 0
        for height in range(self.depth):
            if (self.size >> height) & 1:
                current = node(self.frontier[height], current)
            else:
                current = node(current, self._empty[height])
        return current

    def to_bytes(self):
        """depth (1 byte) || size (u64be) || the frontier as 32-byte big-endian words."""
        words = b"".join(value.to_bytes(32, "big") for value in self.frontier)
        return bytes([self.depth]) + self.size.to_bytes(8, "big") + words

    @classmethod
    def from_bytes(cls, data):
        if len(data) < 9 or len(data) != 9 + 32 * data[0]:
            raise ValueError("malformed tree frontier")
        tree = cls(data[0])
        tree.size = int.from_bytes(data[1:9], "big")
        if tree.size > tree.capacity:
            raise ValueError("malformed tree frontier")
        tree.frontier = [check_field(int.from_bytes(data[9 + 32 * i : 41 + 32 * i], "big")) for i in range(tree.depth)]
        return tree


def root(leaves, depth):
    """The root of the tree holding `leaves` at indices 0.. and empty leaves after them."""
    tree = IncrementalTree(depth)
    for leaf in leaves:
        tree.insert(leaf)
    return tree.root()


def path(leaves, index, depth=DOCUMENT_TREE_DEPTH):
    """The sibling of leaf `index` at every level, bottom-up: the `hash_path` input of the circuits.

    The phone computes this itself from the downloaded leaves (protocol section 8).
    """
    if not 0 <= index < len(leaves) <= 1 << depth:
        raise ValueError("no such leaf")
    empty = empty_roots(depth)
    level = [check_field(leaf) for leaf in leaves]
    siblings = []
    for height in range(depth):
        sibling = index ^ 1
        siblings.append(level[sibling] if sibling < len(level) else empty[height])
        if len(level) % 2:
            level.append(empty[height])
        level = [node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        index >>= 1
    return siblings


def root_from_path(leaf, index, siblings):
    """The root that a leaf, its index and its path lead to: `compute_merkle_root` of the circuits."""
    if not 0 <= index < 1 << len(siblings):
        raise ValueError("index does not fit the path")
    current = check_field(leaf)
    for height, sibling in enumerate(siblings):
        if (index >> height) & 1:
            current = node(sibling, current)
        else:
            current = node(current, sibling)
    return current
