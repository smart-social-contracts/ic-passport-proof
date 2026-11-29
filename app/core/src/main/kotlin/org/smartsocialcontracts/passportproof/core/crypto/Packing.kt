package org.smartsocialcontracts.passportproof.core.crypto

import java.math.BigInteger

/** Byte strings as field elements, the way the circuits pack them (crypto-py/ipp_crypto/packing.py). */
object Packing {
    /** [data] followed by zero bytes up to [size]: how a circuit holds a variable-length value. */
    fun pad(data: ByteArray, size: Int): ByteArray {
        require(data.size <= size) { "${data.size} bytes do not fit in $size" }
        return data + ByteArray(size - data.size)
    }

    /**
     * Splits bytes into big-endian 31-byte integers, returned last chunk first. Mirrors
     * `pack_be_bytes_into_fields::<N, (N + 30) / 31, 31>` of the reused ZKPassport library: when the length is not a
     * multiple of 31 it is the first chunk that is short, and the list is in reverse order.
     */
    fun packBe31(data: ByteArray): List<BigInteger> {
        require(data.isNotEmpty()) { "Nothing to pack" }
        val count = (data.size + 30) / 31
        val first = data.size - (count - 1) * 31
        val chunks = listOf(data.copyOfRange(0, first)) +
            List(count - 1) { i -> data.copyOfRange(first + 31 * i, first + 31 * (i + 1)) }
        return chunks.reversed().map { BigInteger(1, it) }
    }

    /** The first 31 bytes of a 32-byte hash as a big-endian integer; always below the field modulus. */
    fun field31(digest: ByteArray): BigInteger {
        require(digest.size == 32) { "Expected a 32-byte hash" }
        return BigInteger(1, digest.copyOfRange(0, 31))
    }
}
