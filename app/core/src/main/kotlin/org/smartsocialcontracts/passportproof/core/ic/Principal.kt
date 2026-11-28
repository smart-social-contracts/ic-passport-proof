package org.smartsocialcontracts.passportproof.core.ic

import java.util.zip.CRC32

/** An IC principal: up to 29 bytes, written as base32 text with a CRC-32 and dashes every five characters. */
class Principal(val bytes: ByteArray) {
    init {
        require(bytes.size <= MAX_LENGTH) { "A principal has at most $MAX_LENGTH bytes" }
    }

    fun toText(): String {
        val crc = CRC32().apply { update(bytes) }.value
        val checked = byteArrayOf((crc shr 24).toByte(), (crc shr 16).toByte(), (crc shr 8).toByte(), crc.toByte()) + bytes
        return base32Encode(checked).chunked(5).joinToString("-")
    }

    override fun equals(other: Any?) = other is Principal && bytes.contentEquals(other.bytes)
    override fun hashCode() = bytes.contentHashCode()
    override fun toString() = toText()

    companion object {
        const val MAX_LENGTH = 29

        /** The principal of requests that are not signed. On the wire it is the single byte 0x04. */
        val ANONYMOUS = Principal(byteArrayOf(4))

        fun fromText(text: String): Principal {
            require(text == text.lowercase()) { "A principal is written in lower case" }
            val decoded = base32Decode(text.replace("-", ""))
            require(decoded.size >= 4) { "Principal text is too short" }
            val bytes = decoded.copyOfRange(4, decoded.size)
            val principal = Principal(bytes)
            require(principal.toText() == text) { "Principal text has a wrong checksum or layout" }
            return principal
        }

        private const val ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"

        private fun base32Encode(data: ByteArray): String {
            val out = StringBuilder()
            var buffer = 0
            var bits = 0
            for (b in data) {
                buffer = (buffer shl 8) or (b.toInt() and 0xFF)
                bits += 8
                while (bits >= 5) {
                    out.append(ALPHABET[(buffer shr (bits - 5)) and 31])
                    bits -= 5
                }
            }
            if (bits > 0) out.append(ALPHABET[(buffer shl (5 - bits)) and 31])
            return out.toString()
        }

        private fun base32Decode(text: String): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            var buffer = 0
            var bits = 0
            for (c in text) {
                val value = ALPHABET.indexOf(c)
                require(value >= 0) { "Not a principal: bad character '$c'" }
                buffer = (buffer shl 5) or value
                bits += 5
                if (bits >= 8) {
                    out.write((buffer shr (bits - 8)) and 0xFF)
                    bits -= 8
                }
            }
            return out.toByteArray()
        }
    }
}
