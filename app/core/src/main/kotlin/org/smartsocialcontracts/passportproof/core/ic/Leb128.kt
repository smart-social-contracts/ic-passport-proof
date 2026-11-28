package org.smartsocialcontracts.passportproof.core.ic

import java.io.ByteArrayOutputStream
import java.math.BigInteger

/** Unsigned LEB128, used for natural numbers in request ids, the state tree and Candid. */
object Leb128 {
    fun encode(value: BigInteger): ByteArray {
        require(value.signum() >= 0) { "LEB128 value must not be negative" }
        val out = ByteArrayOutputStream()
        var rest = value
        do {
            var byte = rest.and(BigInteger.valueOf(0x7F)).toInt()
            rest = rest.shiftRight(7)
            if (rest.signum() != 0) byte = byte or 0x80
            out.write(byte)
        } while (rest.signum() != 0)
        return out.toByteArray()
    }

    fun encode(value: Long): ByteArray = encode(BigInteger.valueOf(value))

    /** Decodes a whole byte string as one LEB128 number. */
    fun decode(bytes: ByteArray): BigInteger {
        val reader = Reader(bytes, 0)
        val value = reader.readUnsigned()
        require(reader.position == bytes.size) { "Trailing bytes after LEB128" }
        return value
    }

    /** Reads LEB128 and signed LEB128 numbers from a position in a byte array. */
    class Reader(private val bytes: ByteArray, var position: Int) {
        fun readUnsigned(): BigInteger {
            var result = BigInteger.ZERO
            var shift = 0
            while (true) {
                val byte = next()
                result = result.or(BigInteger.valueOf((byte and 0x7F).toLong()).shiftLeft(shift))
                if (byte and 0x80 == 0) return result
                shift += 7
                require(shift <= 7 * 40) { "LEB128 number is too long" }
            }
        }

        fun readSigned(): BigInteger {
            var result = BigInteger.ZERO
            var shift = 0
            while (true) {
                val byte = next()
                result = result.or(BigInteger.valueOf((byte and 0x7F).toLong()).shiftLeft(shift))
                shift += 7
                if (byte and 0x80 == 0) {
                    return if (byte and 0x40 != 0) result.subtract(BigInteger.ONE.shiftLeft(shift)) else result
                }
                require(shift <= 7 * 40) { "LEB128 number is too long" }
            }
        }

        private fun next(): Int {
            require(position < bytes.size) { "Unexpected end of LEB128 input" }
            return bytes[position++].toInt() and 0xFF
        }
    }
}
