"""The document tree: ipp_crypto's incremental (frontier) tree of depth 24, plus the last 64 roots.

Stored as {"frontier": IncrementalTree.to_bytes(), "roots": [32-byte roots, oldest first]}.

Building an IncrementalTree hashes its 24 empty subtrees first, so the last tree is kept on the heap and reused while
its bytes match the stored state. (The heap is rolled back with the state when a call traps.)
"""
from . import crypto_api
from .protocol import u256be

RECENT_ROOTS = 64

_cache = {}


def _tree(frontier):
    hit = _cache.get("tree")
    if hit is not None and hit[0] == frontier:
        return hit[1]
    t = crypto_api.IncrementalTree.from_bytes(frontier)
    _cache["tree"] = (frontier, t)
    return t


def empty_state():
    if "empty" not in _cache:
        t = crypto_api.IncrementalTree(crypto_api.DOC_TREE_DEPTH)
        _cache["empty"] = (t.to_bytes(), t.root())
    return {"frontier": _cache["empty"][0], "roots": []}


def size_of(state):
    return int.from_bytes(state["frontier"][1:9], "big")


def capacity():
    return (1 << crypto_api.DOC_TREE_DEPTH) - 1


def root_of(state):
    """Current root (int). An empty tree has the empty-subtree root."""
    if state["roots"]:
        return int.from_bytes(state["roots"][-1], "big")
    return _tree(state["frontier"]).root()


def append(state, leaf):
    """Append `leaf` (int); `state` is changed in place. Returns (index, new root int)."""
    t = _tree(state["frontier"])
    index = t.insert(leaf)
    root = t.root()
    state["frontier"] = t.to_bytes()
    _cache["tree"] = (state["frontier"], t)
    state["roots"] = (state["roots"] + [u256be(root)])[-RECENT_ROOTS:]
    return index, root
