"""Poseidon2 over the BN254 scalar field, as Noir and Barretenberg compute it.

`poseidon2_hash(inputs, length)` equals `Poseidon2::hash(inputs, length)` of the Noir library
noir-lang/poseidon v0.3.0, which every circuit in circuits/ uses.
"""
from ipp_crypto._poseidon2_constants import FIRST_FULL, INTERNAL_DIAGONAL, PARTIAL, SECOND_FULL

# The BN254 scalar field modulus r: every circuit value ("field") is an integer in [0, FIELD_MODULUS).
FIELD_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617

_RATE = 3


def check_field(value):
    """Return `value` if it is a canonical field element, else raise ValueError."""
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < FIELD_MODULUS:
        raise ValueError("not a BN254 field element: %r" % (value,))
    return value


def _external(s):
    # The 4x4 MDS matrix of the Poseidon2 paper, section 5.1, written as its addition chain.
    t0 = s[0] + s[1]
    t1 = s[2] + s[3]
    t2 = 2 * s[1] + t1
    t3 = 2 * s[3] + t0
    t4 = 4 * t1 + t3
    t5 = 4 * t0 + t2
    return [(t3 + t5) % FIELD_MODULUS, t5 % FIELD_MODULUS, (t2 + t4) % FIELD_MODULUS, t4 % FIELD_MODULUS]


def _internal(s):
    total = s[0] + s[1] + s[2] + s[3]
    return [(s[i] * INTERNAL_DIAGONAL[i] + total) % FIELD_MODULUS for i in range(4)]


def _full_round(s, constants, r):
    return _external([pow(s[i] + constants[4 * r + i], 5, FIELD_MODULUS) for i in range(4)])


def poseidon2_permutation(state):
    """The Poseidon2 permutation of four field elements."""
    if len(state) != 4:
        raise ValueError("the Poseidon2 state has four elements")
    s = _external([check_field(x) for x in state])
    for r in range(4):
        s = _full_round(s, FIRST_FULL, r)
    for constant in PARTIAL:
        s[0] = pow(s[0] + constant, 5, FIELD_MODULUS)
        s = _internal(s)
    for r in range(4):
        s = _full_round(s, SECOND_FULL, r)
    return s


def poseidon2_hash(inputs, length=None):
    """Hash the first `length` elements of `inputs` (all of them by default) to one field element.

    A sponge with rate 3 and capacity 1; the capacity starts at length * 2^64, so the length is part of the hash.
    """
    if length is None:
        length = len(inputs)
    if not 0 <= length <= len(inputs):
        raise ValueError("length is outside the inputs")
    state = [0, 0, 0, length << 64]
    absorbed = 0
    for element in inputs[:length]:
        state[absorbed] = (state[absorbed] + check_field(element)) % FIELD_MODULUS
        absorbed += 1
        if absorbed == _RATE:
            state = poseidon2_permutation(state)
            absorbed = 0
    # A full last block was already permuted; an empty message is permuted once.
    if absorbed or length == 0:
        state = poseidon2_permutation(state)
    return state[0]
