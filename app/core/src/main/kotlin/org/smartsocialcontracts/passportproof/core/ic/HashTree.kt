package org.smartsocialcontracts.passportproof.core.ic

/** The partial state tree inside a certificate (IC interface spec, "Certification"). */
sealed class HashTree {
    object Empty : HashTree()
    class Fork(val left: HashTree, val right: HashTree) : HashTree()
    class Labeled(val label: ByteArray, val subtree: HashTree) : HashTree()
    class Leaf(val value: ByteArray) : HashTree()
    class Pruned(val hash: ByteArray) : HashTree()

    /** The root hash that the subnet's signature covers. */
    fun rootHash(): ByteArray = when (this) {
        Empty -> hashWith("ic-hashtree-empty")
        is Fork -> hashWith("ic-hashtree-fork", left.rootHash(), right.rootHash())
        is Labeled -> hashWith("ic-hashtree-labeled", label, subtree.rootHash())
        is Leaf -> hashWith("ic-hashtree-leaf", value)
        is Pruned -> hash
    }

    /** The leaf at [path], or null if the path is absent, pruned, or does not end in a leaf. */
    fun lookup(path: List<ByteArray>): ByteArray? = (subtree(path) as? Leaf)?.value

    /** The subtree at [path], or null if the path is absent or hidden by pruning. */
    fun subtree(path: List<ByteArray>): HashTree? {
        var current: HashTree = this
        for (label in path) {
            current = current.labeledChildren().firstOrNull { it.label.contentEquals(label) }?.subtree ?: return null
        }
        return current
    }

    /** The labeled subtrees directly below this node, in tree order. */
    fun labeledChildren(): List<Labeled> = when (this) {
        is Fork -> left.labeledChildren() + right.labeledChildren()
        is Labeled -> listOf(this)
        else -> emptyList()
    }

    fun lookupText(vararg path: String): String? = lookup(path.map { it.toByteArray() })?.toString(Charsets.UTF_8)

    companion object {
        fun fromCbor(value: Cbor, depth: Int = 0): HashTree {
            if (depth > 128) throw CborException("Hash tree nested too deeply")
            val items = (value as? Cbor.Array)?.items ?: throw CborException("Hash tree node is not an array")
            val kind = (items.firstOrNull() as? Cbor.UInt)?.value ?: throw CborException("Hash tree node has no tag")
            return when {
                kind == 0L && items.size == 1 -> Empty
                kind == 1L && items.size == 3 -> Fork(fromCbor(items[1], depth + 1), fromCbor(items[2], depth + 1))
                kind == 2L && items.size == 3 -> Labeled(bytes(items[1]), fromCbor(items[2], depth + 1))
                kind == 3L && items.size == 2 -> Leaf(bytes(items[1]))
                kind == 4L && items.size == 2 -> Pruned(bytes(items[1]).also {
                    if (it.size != 32) throw CborException("A pruned hash has 32 bytes")
                })
                else -> throw CborException("Bad hash tree node $kind with ${items.size} items")
            }
        }

        private fun bytes(value: Cbor) = (value as? Cbor.Bytes)?.value ?: throw CborException("Expected a byte string in the hash tree")

        /** SHA-256 over the domain separator (a length byte and the text) followed by the parts. */
        private fun hashWith(domain: String, vararg parts: ByteArray): ByteArray {
            val separator = byteArrayOf(domain.length.toByte()) + domain.toByteArray(Charsets.US_ASCII)
            return RequestId.sha256(parts.fold(separator) { acc, part -> acc + part })
        }
    }
}
