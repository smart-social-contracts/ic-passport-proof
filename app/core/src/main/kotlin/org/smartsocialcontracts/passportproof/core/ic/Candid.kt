package org.smartsocialcontracts.passportproof.core.ic

import java.io.ByteArrayOutputStream
import java.math.BigInteger

class CandidException(message: String) : Exception(message)

/** The Candid types the app sends. Everything the app receives is decoded from the wire type, see [CandidDecoder]. */
sealed class CandidType {
    object Nat8 : CandidType()
    object Nat32 : CandidType()
    object Nat64 : CandidType()
    object Text : CandidType()
    class Vec(val inner: CandidType) : CandidType()
    class Record(val fields: List<Pair<String, CandidType>>) : CandidType()

    /** A record whose fields are numbered from 0 instead of named, as Candid writes `record { text; text }`. */
    class Tuple(val items: List<CandidType>) : CandidType()

    companion object {
        val Blob: CandidType = Vec(Nat8)
    }
}

/** A Candid value. Records and variants are keyed by the hash of the field name, as on the wire. */
sealed class CandidValue {
    data class Num(val value: BigInteger) : CandidValue()
    data class Bool(val value: Boolean) : CandidValue()
    data class Text(val value: String) : CandidValue()
    class Blob(val value: ByteArray) : CandidValue() {
        override fun equals(other: Any?) = other is Blob && value.contentEquals(other.value)
        override fun hashCode() = value.contentHashCode()
    }
    data class Vec(val items: List<CandidValue>) : CandidValue()
    data class Opt(val value: CandidValue?) : CandidValue()
    data class Record(val fields: Map<Long, CandidValue>) : CandidValue() {
        operator fun get(name: String): CandidValue? = fields[Candid.idHash(name)]
    }
    data class Variant(val id: Long, val value: CandidValue) : CandidValue() {
        fun isCase(name: String) = id == Candid.idHash(name)
    }
    class Principal(val value: org.smartsocialcontracts.passportproof.core.ic.Principal) : CandidValue()
    object Null : CandidValue()

    companion object {
        fun nat(value: Long) = Num(BigInteger.valueOf(value))
        fun record(vararg fields: Pair<String, CandidValue>) = Record(fields.associate { (name, v) -> Candid.idHash(name) to v })
    }
}

object Candid {
    /** The hash that stands for a field name on the wire. */
    fun idHash(name: String): Long =
        name.toByteArray(Charsets.UTF_8).fold(0L) { h, b -> (h * 223 + (b.toLong() and 0xFF)) and 0xFFFFFFFFL }

    // Type codes, as signed LEB128 numbers.
    internal const val NULL = -1L
    internal const val BOOL = -2L
    internal const val NAT = -3L
    internal const val INT = -4L
    internal const val NAT8 = -5L
    internal const val NAT16 = -6L
    internal const val NAT32 = -7L
    internal const val NAT64 = -8L
    internal const val INT8 = -9L
    internal const val INT16 = -10L
    internal const val INT32 = -11L
    internal const val INT64 = -12L
    internal const val TEXT = -15L
    internal const val RESERVED = -16L
    internal const val EMPTY = -17L
    internal const val OPT = -18L
    internal const val VEC = -19L
    internal const val RECORD = -20L
    internal const val VARIANT = -21L
    internal const val FUNC = -22L
    internal const val PRINCIPAL = -24L
    internal val MAGIC = "DIDL".toByteArray()

    internal fun sleb(value: Long): ByteArray {
        val out = ByteArrayOutputStream()
        var rest = value
        while (true) {
            val byte = (rest and 0x7F).toInt()
            rest = rest shr 7
            val done = (rest == 0L && byte and 0x40 == 0) || (rest == -1L && byte and 0x40 != 0)
            out.write(if (done) byte else byte or 0x80)
            if (done) return out.toByteArray()
        }
    }
}

/** Encodes an argument list for the types in [CandidType]. */
object CandidEncoder {
    fun encode(args: List<Pair<CandidType, CandidValue>>): ByteArray {
        val table = TypeTable()
        val argTypes = args.map { (type, _) -> table.codeOf(type) }
        val out = ByteArrayOutputStream()
        out.write(Candid.MAGIC)
        out.write(Leb128.encode(table.entries.size.toLong()))
        table.entries.forEach { out.write(it) }
        out.write(Leb128.encode(argTypes.size.toLong()))
        argTypes.forEach { out.write(Candid.sleb(it)) }
        args.forEach { (type, value) -> writeValue(out, type, value) }
        return out.toByteArray()
    }

    private class TypeTable {
        val entries = mutableListOf<ByteArray>()

        fun codeOf(type: CandidType): Long = when (type) {
            CandidType.Nat8 -> Candid.NAT8
            CandidType.Nat32 -> Candid.NAT32
            CandidType.Nat64 -> Candid.NAT64
            CandidType.Text -> Candid.TEXT
            is CandidType.Vec -> index(Candid.sleb(Candid.VEC) + Candid.sleb(codeOf(type.inner)))
            is CandidType.Record -> {
                val fields = sorted(type).map { (name, fieldType) -> Leb128.encode(Candid.idHash(name)) + Candid.sleb(codeOf(fieldType)) }
                index(Candid.sleb(Candid.RECORD) + Leb128.encode(fields.size.toLong()) + fields.fold(ByteArray(0)) { a, f -> a + f })
            }
            is CandidType.Tuple -> {
                val fields = type.items.mapIndexed { i, item -> Leb128.encode(i.toLong()) + Candid.sleb(codeOf(item)) }
                index(Candid.sleb(Candid.RECORD) + Leb128.encode(fields.size.toLong()) + fields.fold(ByteArray(0)) { a, f -> a + f })
            }
        }

        private fun index(entry: ByteArray): Long {
            val existing = entries.indexOfFirst { it.contentEquals(entry) }
            if (existing >= 0) return existing.toLong()
            entries.add(entry)
            return (entries.size - 1).toLong()
        }
    }

    private fun sorted(type: CandidType.Record) = type.fields.sortedBy { Candid.idHash(it.first) }

    private fun writeValue(out: ByteArrayOutputStream, type: CandidType, value: CandidValue) {
        when (type) {
            CandidType.Nat8 -> out.write(fixed(num(value), 1))
            CandidType.Nat32 -> out.write(fixed(num(value), 4))
            CandidType.Nat64 -> out.write(fixed(num(value), 8))
            CandidType.Text -> {
                val utf8 = (value as? CandidValue.Text ?: mismatch(type, value)).value.toByteArray(Charsets.UTF_8)
                out.write(Leb128.encode(utf8.size.toLong())); out.write(utf8)
            }
            is CandidType.Vec -> when {
                type.inner == CandidType.Nat8 && value is CandidValue.Blob -> {
                    out.write(Leb128.encode(value.value.size.toLong())); out.write(value.value)
                }
                value is CandidValue.Vec -> {
                    out.write(Leb128.encode(value.items.size.toLong()))
                    value.items.forEach { writeValue(out, type.inner, it) }
                }
                else -> mismatch(type, value)
            }
            is CandidType.Record -> {
                val record = value as? CandidValue.Record ?: mismatch(type, value)
                for ((name, fieldType) in sorted(type)) {
                    writeValue(out, fieldType, record.fields[Candid.idHash(name)] ?: throw CandidException("Missing field $name"))
                }
            }
            is CandidType.Tuple -> {
                val record = value as? CandidValue.Record ?: mismatch(type, value)
                type.items.forEachIndexed { i, item -> writeValue(out, item, record.fields[i.toLong()] ?: throw CandidException("Missing item $i")) }
            }
        }
    }

    private fun num(value: CandidValue) = (value as? CandidValue.Num ?: mismatch("number", value)).value

    /** Little-endian, [size] bytes; rejects values that do not fit. */
    private fun fixed(value: BigInteger, size: Int): ByteArray {
        if (value.signum() < 0 || value.bitLength() > size * 8) throw CandidException("Number $value does not fit in $size bytes")
        return ByteArray(size) { value.shiftRight(8 * it).toInt().toByte() }
    }

    private fun mismatch(type: Any, value: CandidValue): Nothing = throw CandidException("Value $value does not match type $type")
}

/** Decodes a Candid message by its own type table. The input comes from the network and is not trusted. */
object CandidDecoder {
    private const val MAX_DEPTH = 32

    fun decode(bytes: ByteArray): List<CandidValue> = Reader(bytes).readMessage()

    private sealed class Wire {
        class Opt(val inner: Long) : Wire()
        class Vec(val inner: Long) : Wire()
        class Record(val fields: List<Pair<Long, Long>>) : Wire()
        class Variant(val fields: List<Pair<Long, Long>>) : Wire()

        /** A function. Its type is read so that a message whose table has one can be read; the app takes no such value. */
        object Func : Wire()
    }

    private class Reader(val bytes: ByteArray) {
        val leb = Leb128.Reader(bytes, 0)
        var table: List<Wire> = emptyList()

        fun readMessage(): List<CandidValue> {
            try {
                for (i in Candid.MAGIC.indices) if (next() != Candid.MAGIC[i].toInt()) throw CandidException("Not a Candid message")
                table = List(count()) { readTypeEntry() }
                val argTypes = List(count()) { leb.readSigned().toLong() }
                val values = argTypes.map { readValue(it, 0) }
                if (leb.position != bytes.size) throw CandidException("Trailing bytes after the Candid values")
                return values
            } catch (e: IllegalArgumentException) {
                throw CandidException("Malformed Candid: ${e.message}")
            }
        }

        private fun readTypeEntry(): Wire = when (val opcode = leb.readSigned().toLong()) {
            Candid.OPT -> Wire.Opt(leb.readSigned().toLong())
            Candid.VEC -> Wire.Vec(leb.readSigned().toLong())
            Candid.RECORD -> Wire.Record(List(count()) { leb.readUnsigned().toLong() to leb.readSigned().toLong() })
            Candid.VARIANT -> Wire.Variant(List(count()) { leb.readUnsigned().toLong() to leb.readSigned().toLong() })
            Candid.FUNC -> {
                // The argument types, the result types, then the annotations (query, oneway), one byte each.
                repeat(2) { repeat(count()) { leb.readSigned() } }
                repeat(count()) { next() }
                Wire.Func
            }
            else -> throw CandidException("Unsupported type table entry $opcode")
        }

        fun readValue(type: Long, depth: Int): CandidValue {
            if (depth > MAX_DEPTH) throw CandidException("Candid value nested too deeply")
            if (type >= 0) return readCompound(table.getOrNull(type.toInt()) ?: throw CandidException("Bad type index $type"), depth)
            return when (type) {
                Candid.NULL, Candid.RESERVED -> CandidValue.Null
                Candid.BOOL -> CandidValue.Bool(next() == 1)
                Candid.NAT -> CandidValue.Num(leb.readUnsigned())
                Candid.INT -> CandidValue.Num(leb.readSigned())
                Candid.NAT8 -> CandidValue.Num(fixed(1, false))
                Candid.NAT16 -> CandidValue.Num(fixed(2, false))
                Candid.NAT32 -> CandidValue.Num(fixed(4, false))
                Candid.NAT64 -> CandidValue.Num(fixed(8, false))
                Candid.INT8 -> CandidValue.Num(fixed(1, true))
                Candid.INT16 -> CandidValue.Num(fixed(2, true))
                Candid.INT32 -> CandidValue.Num(fixed(4, true))
                Candid.INT64 -> CandidValue.Num(fixed(8, true))
                Candid.TEXT -> CandidValue.Text(String(take(length()), Charsets.UTF_8))
                Candid.PRINCIPAL -> {
                    if (next() != 1) throw CandidException("Opaque principal reference")
                    CandidValue.Principal(Principal(take(length())))
                }
                else -> throw CandidException("Unsupported type $type")
            }
        }

        private fun readCompound(wire: Wire, depth: Int): CandidValue = when (wire) {
            is Wire.Opt -> CandidValue.Opt(if (next() == 0) null else readValue(wire.inner, depth + 1))
            is Wire.Vec ->
                if (wire.inner == Candid.NAT8) CandidValue.Blob(take(length()))
                else CandidValue.Vec(List(count()) { readValue(wire.inner, depth + 1) })
            is Wire.Record -> CandidValue.Record(wire.fields.associate { (id, type) -> id to readValue(type, depth + 1) })
            is Wire.Variant -> {
                val (id, type) = wire.fields.getOrNull(count(wire.fields.size)) ?: throw CandidException("Bad variant index")
                CandidValue.Variant(id, readValue(type, depth + 1))
            }
            Wire.Func -> throw CandidException("Unsupported value: a function")
        }

        /** A length or count that cannot exceed the bytes that are left, so a forged one cannot allocate memory. */
        private fun count(max: Int = bytes.size - leb.position): Int {
            val n = leb.readUnsigned()
            if (n > BigInteger.valueOf(max.toLong())) throw CandidException("Candid length exceeds the input")
            return n.toInt()
        }

        private fun length() = count()

        private fun take(n: Int): ByteArray {
            if (n > bytes.size - leb.position) throw CandidException("Unexpected end of Candid input")
            return bytes.copyOfRange(leb.position, leb.position + n).also { leb.position += n }
        }

        private fun fixed(size: Int, signed: Boolean): BigInteger {
            val raw = take(size).reversedArray()
            return if (signed) BigInteger(raw) else BigInteger(1, raw)
        }

        private fun next(): Int {
            if (leb.position >= bytes.size) throw CandidException("Unexpected end of Candid input")
            return bytes[leb.position++].toInt() and 0xFF
        }
    }
}
