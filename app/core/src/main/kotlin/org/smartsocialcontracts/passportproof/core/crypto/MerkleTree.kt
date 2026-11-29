package org.smartsocialcontracts.passportproof.core.crypto

import java.math.BigInteger

/**
 * Binary Poseidon2 trees: the registry's document tree (depth 24) and the trust-anchor tree (depth 16). A node is
 * `Poseidon2::hash([left, right], 2)`, an empty leaf is 0, leaves fill from index 0. A port of
 * crypto-py/ipp_crypto/merkle.py; the phone computes its own path from the downloaded leaves (protocol section 8).
 */
object MerkleTree {
    const val DOCUMENT_TREE_DEPTH = 24
    const val CSCA_TREE_DEPTH = 16

    fun node(left: BigInteger, right: BigInteger): BigInteger = Poseidon2.hash(left, right)

    /** Roots of the empty subtrees of height 0 (the empty leaf) up to [depth]. */
    fun emptyRoots(depth: Int): List<BigInteger> {
        val roots = mutableListOf(BigInteger.ZERO)
        repeat(depth) { roots.add(node(roots.last(), roots.last())) }
        return roots
    }

    /** The root of the tree holding [leaves] at indices 0 and up, and empty leaves after them. */
    fun root(leaves: List<BigInteger>, depth: Int): BigInteger {
        require(leaves.size <= (1L shl depth) - 1) { "The tree is full" }
        val empty = emptyRoots(depth)
        var level = leaves.map(Poseidon2::checkField)
        for (height in 0 until depth) {
            if (level.isEmpty()) return empty[depth]
            level = parents(level, empty[height])
        }
        return level.single()
    }

    /** The sibling of leaf [index] at every level, bottom-up: the `hash_path` input of the circuits. */
    fun path(leaves: List<BigInteger>, index: Int, depth: Int = DOCUMENT_TREE_DEPTH): List<BigInteger> {
        require(index in leaves.indices && leaves.size <= 1L shl depth) { "No such leaf" }
        val empty = emptyRoots(depth)
        var level = leaves.map(Poseidon2::checkField)
        var position = index
        val siblings = mutableListOf<BigInteger>()
        for (height in 0 until depth) {
            val sibling = position xor 1
            siblings.add(if (sibling < level.size) level[sibling] else empty[height])
            level = parents(level, empty[height])
            position = position shr 1
        }
        return siblings
    }

    /** The root that a leaf, its index and its path lead to: `compute_merkle_root` of the circuits. */
    fun rootFromPath(leaf: BigInteger, index: Long, siblings: List<BigInteger>): BigInteger {
        require(index in 0 until (1L shl siblings.size)) { "Index does not fit the path" }
        var current = Poseidon2.checkField(leaf)
        siblings.forEachIndexed { height, sibling ->
            current = if ((index shr height) and 1L == 1L) node(sibling, current) else node(current, sibling)
        }
        return current
    }

    /** The next level up; an odd last node is paired with the empty node of its height. */
    private fun parents(level: List<BigInteger>, empty: BigInteger): List<BigInteger> =
        (level + if (level.size % 2 == 1) listOf(empty) else emptyList()).chunked(2).map { (l, r) -> node(l, r) }
}
