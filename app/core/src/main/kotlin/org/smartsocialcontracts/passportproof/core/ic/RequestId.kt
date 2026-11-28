package org.smartsocialcontracts.passportproof.core.ic

import java.security.MessageDigest

/** The representation-independent hash of a request's `content` map (IC interface spec, "Request ids"). */
object RequestId {
    /**
     * Values may be [String] (hashed as UTF-8), [ByteArray] (as is), [Long] (a natural number, as LEB128) or a
     * [List] of those (hash of the concatenated element hashes).
     */
    fun of(content: Map<String, Any>): ByteArray {
        val fields = content.map { (name, value) -> sha256(name.toByteArray(Charsets.US_ASCII)) + hashValue(value) }
        // Fields are sorted as byte strings, lowest first.
        val sorted = fields.sortedWith { a, b -> compareUnsigned(a, b) }
        return sha256(sorted.fold(ByteArray(0)) { acc, field -> acc + field })
    }

    private fun hashValue(value: Any): ByteArray = when (value) {
        is String -> sha256(value.toByteArray(Charsets.UTF_8))
        is ByteArray -> sha256(value)
        is Long -> sha256(Leb128.encode(value))
        is List<*> -> sha256(value.fold(ByteArray(0)) { acc, item -> acc + hashValue(requireNotNull(item)) })
        else -> throw IllegalArgumentException("Cannot hash ${value::class.simpleName}")
    }

    fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        for (i in 0 until minOf(a.size, b.size)) {
            val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (diff != 0) return diff
        }
        return a.size - b.size
    }

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
}
