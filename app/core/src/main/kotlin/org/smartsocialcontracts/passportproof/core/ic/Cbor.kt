package org.smartsocialcontracts.passportproof.core.ic

import java.io.ByteArrayOutputStream

/** The CBOR values the IC speaks: unsigned and negative integers, byte and text strings, arrays, maps and tags. */
sealed class Cbor {
    data class UInt(val value: Long) : Cbor()
    data class NInt(val value: Long) : Cbor()
    class Bytes(val value: ByteArray) : Cbor() {
        override fun equals(other: Any?) = other is Bytes && value.contentEquals(other.value)
        override fun hashCode() = value.contentHashCode()
        override fun toString() = "Bytes(${value.toHex()})"
    }
    data class Text(val value: String) : Cbor()
    data class Array(val items: List<Cbor>) : Cbor()
    data class Map(val entries: List<Pair<Cbor, Cbor>>) : Cbor() {
        operator fun get(key: String): Cbor? = entries.firstOrNull { (k, _) -> k is Text && k.value == key }?.second
    }
    data class Tag(val tag: Long, val value: Cbor) : Cbor()
    data class Simple(val value: Int) : Cbor()
}

class CborException(message: String) : Exception(message)

object CborCodec {
    /** The self-describe tag the IC puts in front of every request and response. */
    const val SELF_DESCRIBE_TAG = 55799L

    private const val MAX_DEPTH = 64

    fun encode(value: Cbor, selfDescribe: Boolean = true): ByteArray {
        val out = ByteArrayOutputStream()
        if (selfDescribe) writeHead(out, 6, SELF_DESCRIBE_TAG)
        write(out, value)
        return out.toByteArray()
    }

    /** Decodes exactly one value and removes the self-describe tag if there is one. Input is untrusted. */
    fun decode(bytes: ByteArray): Cbor {
        val reader = Reader(bytes)
        var value = reader.read(0)
        if (reader.position != bytes.size) throw CborException("Trailing bytes after the CBOR value")
        if (value is Cbor.Tag && value.tag == SELF_DESCRIBE_TAG) value = value.value
        return value
    }

    private fun write(out: ByteArrayOutputStream, value: Cbor) {
        when (value) {
            is Cbor.UInt -> writeHead(out, 0, value.value)
            is Cbor.NInt -> writeHead(out, 1, -1 - value.value)
            is Cbor.Bytes -> { writeHead(out, 2, value.value.size.toLong()); out.write(value.value) }
            is Cbor.Text -> {
                val utf8 = value.value.toByteArray(Charsets.UTF_8)
                writeHead(out, 3, utf8.size.toLong()); out.write(utf8)
            }
            is Cbor.Array -> { writeHead(out, 4, value.items.size.toLong()); value.items.forEach { write(out, it) } }
            is Cbor.Map -> {
                writeHead(out, 5, value.entries.size.toLong())
                value.entries.forEach { (k, v) -> write(out, k); write(out, v) }
            }
            is Cbor.Tag -> { writeHead(out, 6, value.tag); write(out, value.value) }
            is Cbor.Simple -> out.write(0xE0 or value.value)
        }
    }

    private fun writeHead(out: ByteArrayOutputStream, major: Int, argument: Long) {
        val m = major shl 5
        when {
            argument < 24 -> out.write(m or argument.toInt())
            argument < 0x100 -> { out.write(m or 24); out.write(argument.toInt()) }
            argument < 0x10000 -> { out.write(m or 25); out.write((argument shr 8).toInt()); out.write(argument.toInt()) }
            argument < 0x100000000L -> {
                out.write(m or 26)
                for (shift in 24 downTo 0 step 8) out.write((argument shr shift).toInt())
            }
            else -> {
                out.write(m or 27)
                for (shift in 56 downTo 0 step 8) out.write((argument shr shift).toInt())
            }
        }
    }

    private const val INDEFINITE = 31
    private const val BREAK = 0xFF.toByte()

    private class Reader(val bytes: ByteArray) {
        var position = 0

        fun read(depth: Int): Cbor {
            if (depth > MAX_DEPTH) throw CborException("CBOR nested too deeply")
            val initial = byte()
            val major = initial shr 5
            val info = initial and 0x1F
            if (major == 7) return readSimple(info)
            // The replica sends query replies as an indefinite-length map (serde's flatten). Arrays and maps of
            // indefinite length are read up to their break byte; each item takes at least one byte, so this ends.
            if (info == INDEFINITE && major == 4) return Cbor.Array(untilBreak { read(depth + 1) })
            if (info == INDEFINITE && major == 5) return Cbor.Map(untilBreak { read(depth + 1) to read(depth + 1) })
            val argument = readArgument(info)
            return when (major) {
                0 -> Cbor.UInt(argument)
                1 -> Cbor.NInt(-1 - argument)
                2 -> Cbor.Bytes(take(argument))
                3 -> Cbor.Text(String(take(argument), Charsets.UTF_8))
                4 -> Cbor.Array(List(count(argument)) { read(depth + 1) })
                5 -> Cbor.Map(List(count(argument)) { read(depth + 1) to read(depth + 1) })
                else -> Cbor.Tag(argument, read(depth + 1))
            }
        }

        private fun readSimple(info: Int): Cbor {
            if (info == INDEFINITE) throw CborException("A break byte outside an indefinite-length array or map")
            if (info > 23) throw CborException("Floats and extended simple values are not supported")
            return Cbor.Simple(info)
        }

        private fun <T> untilBreak(item: () -> T): List<T> {
            val items = mutableListOf<T>()
            while (true) {
                if (position >= bytes.size) throw CborException("Unexpected end of CBOR input")
                if (bytes[position] == BREAK) {
                    position++
                    return items
                }
                items.add(item())
            }
        }

        private fun readArgument(info: Int): Long = when {
            info < 24 -> info.toLong()
            info in 24..27 -> {
                var value = 0L
                repeat(1 shl (info - 24)) { value = (value shl 8) or byte().toLong() }
                if (value < 0) throw CborException("Integer does not fit in 63 bits")
                value
            }
            else -> throw CborException("Indefinite-length strings and reserved values are not supported")
        }

        /** An item count can never exceed the bytes left, so a forged length cannot allocate memory. */
        private fun count(n: Long): Int {
            if (n > bytes.size - position) throw CborException("CBOR length exceeds the input")
            return n.toInt()
        }

        private fun take(n: Long): ByteArray {
            val length = count(n)
            return bytes.copyOfRange(position, position + length).also { position += length }
        }

        private fun byte(): Int {
            if (position >= bytes.size) throw CborException("Unexpected end of CBOR input")
            return bytes[position++].toInt() and 0xFF
        }
    }
}

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0) { "Odd-length hex string" }
    return ByteArray(length / 2) { substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
