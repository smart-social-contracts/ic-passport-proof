package org.smartsocialcontracts.passportproof.core.ic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/** The example tree of the IC interface specification, "Certification". */
class HashTreeTest {
    private val fullTree = "8301830183024161830183018302417882034568656c6c6f810083024179820345776f726c6483024162820344676f6f648301830241638100830241648203476d6f726e696e67"
    private val prunedTree = "83018301830241618301820458201b4feff9bef8131788b0c9dc6dbad6e81e524249c879e9f10f71ce3749f5a63883024179820345776f726c6483024162820458207b32ac0c6ba8ce35ac82c255fc7906f7fc130dab2a090f80fe12f9c2cae83ba6830182045820ec8324b8a1f1ac16bd2e806edba78006479c9877fed4eb464a25485465af601d830241648203476d6f726e696e67"
    private val rootHash = "eb5c5b2195e62d996b84c9bcc8259d19a83786a2f59e0878cec84c811f669aa0"

    private fun tree(hex: String) = HashTree.fromCbor(CborCodec.decode(hex.hexToBytes()))
    private fun path(vararg labels: String) = labels.map { it.toByteArray() }

    @Test
    fun rootHashOfTheFullAndThePrunedTreeMatchTheSpecification() {
        assertEquals(rootHash, tree(fullTree).rootHash().toHex())
        assertEquals(rootHash, tree(prunedTree).rootHash().toHex())
    }

    @Test
    fun looksUpValues() {
        val full = tree(fullTree)
        assertArrayEquals("hello".toByteArray(), full.lookup(path("a", "x")))
        assertArrayEquals("morning".toByteArray(), full.lookup(path("d")))
        assertNull(full.lookup(path("e")))
        assertNull("a path that ends in a node, not a leaf", full.lookup(path("a")))
    }

    @Test
    fun prunedPartsAreNotFound() {
        val pruned = tree(prunedTree)
        assertArrayEquals("world".toByteArray(), pruned.lookup(path("a", "y")))
        assertNull(pruned.lookup(path("a", "x")))
        assertNull(pruned.lookup(path("b")))
    }

    @Test
    fun rejectsMalformedTrees() {
        for (hex in listOf("80", "8105", "8301", "820458", "8204410000")) {
            assertThrows(hex, CborException::class.java) { tree(hex) }
        }
    }
}
