package org.smartsocialcontracts.passportproof.core.protocol

import org.smartsocialcontracts.passportproof.core.ic.Candid
import org.smartsocialcontracts.passportproof.core.ic.CandidValue
import org.smartsocialcontracts.passportproof.core.ic.Leb128
import org.smartsocialcontracts.passportproof.core.ic.Principal
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger

/** A Candid type as written in a `.did` file. */
sealed class DidType {
    data class Prim(val name: String) : DidType()
    data class Vec(val inner: DidType) : DidType()
    data class Opt(val inner: DidType) : DidType()
    data class Rec(val fields: List<Pair<String, DidType>>) : DidType()
    data class Var(val cases: List<Pair<String, DidType>>) : DidType()
    data class Ref(val name: String) : DidType()
    /** `func (...) -> (...) query`. Only its type is ever written, for a message whose type table has one. */
    data class Func(val args: List<DidType>, val results: List<DidType>, val annotations: List<String>) : DidType()
}

class DidMethod(val name: String, val args: List<DidType>, val results: List<DidType>, val isQuery: Boolean)

/** The type definitions and the service of a `.did` file: only what the registry's interface uses. */
class DidFile private constructor(val types: Map<String, DidType>, val methods: Map<String, DidMethod>) {
    fun resolve(type: DidType): DidType = if (type is DidType.Ref) resolve(types[type.name] ?: error("Unknown type ${type.name}")) else type

    fun record(name: String): DidType.Rec = resolve(DidType.Ref(name)) as DidType.Rec
    fun variant(name: String): DidType.Var = resolve(DidType.Ref(name)) as DidType.Var

    companion object {
        fun read(file: File): DidFile = Parser(tokenize(file.readText())).file()

        private fun tokenize(text: String): List<String> {
            val tokens = mutableListOf<String>()
            var i = 0
            while (i < text.length) {
                val c = text[i]
                when {
                    c.isWhitespace() -> i++
                    text.startsWith("//", i) -> i = text.indexOf('\n', i).let { if (it < 0) text.length else it }
                    text.startsWith("->", i) -> { tokens.add("->"); i += 2 }
                    c == '"' -> { val end = text.indexOf('"', i + 1); tokens.add(text.substring(i, end + 1)); i = end + 1 }
                    c.isLetterOrDigit() || c == '_' -> { val start = i; while (i < text.length && (text[i].isLetterOrDigit() || text[i] == '_')) i++; tokens.add(text.substring(start, i)) }
                    else -> { tokens.add(c.toString()); i++ }
                }
            }
            return tokens
        }

        private val FUNC_ANNOTATIONS = setOf("query", "oneway", "composite_query")

        /** What stands for a member on the wire: a number is itself, a name is its hash. */
        fun memberId(name: String): Long = name.toLongOrNull() ?: Candid.idHash(name)

        private val primitives = setOf("nat", "nat8", "nat16", "nat32", "nat64", "int", "int8", "int16", "int32", "int64", "text", "blob", "bool", "principal", "null", "float32", "float64", "reserved", "empty")

        private class Parser(val t: List<String>) {
            var i = 0
            fun peek() = t.getOrNull(i)
            fun next() = t[i++]
            fun expect(s: String) = check(next() == s) { "Expected $s at token $i" }

            fun file(): DidFile {
                val types = linkedMapOf<String, DidType>()
                val methods = linkedMapOf<String, DidMethod>()
                while (i < t.size) {
                    when (peek()) {
                        "type" -> { next(); val name = next(); expect("="); types[name] = type(); expect(";") }
                        "service" -> { service(methods) }
                        else -> error("Unexpected '${peek()}'")
                    }
                }
                return DidFile(types, methods)
            }

            fun service(methods: MutableMap<String, DidMethod>) {
                next(); expect(":"); typeList(); expect("->"); expect("{")
                while (peek() != "}") {
                    val name = next().trim('"')
                    expect(":")
                    val args = typeList()
                    expect("->")
                    val results = typeList()
                    var query = false
                    while (peek() in setOf("query", "oneway", "composite_query")) { if (next() == "query") query = true }
                    expect(";")
                    methods[name] = DidMethod(name, args, results, query)
                }
                expect("}")
                if (peek() == ";") next()
            }

            fun typeList(): List<DidType> {
                expect("(")
                val list = mutableListOf<DidType>()
                while (peek() != ")") { list.add(type()); if (peek() == ",") next() }
                expect(")")
                return list
            }

            fun type(): DidType = when (val token = next()) {
                "vec" -> DidType.Vec(type())
                "opt" -> DidType.Opt(type())
                "record" -> DidType.Rec(members(numbered = true).map { (name, type) -> name to (type ?: DidType.Prim("null")) })
                "variant" -> DidType.Var(members(numbered = false).map { (name, type) -> name to (type ?: DidType.Prim("null")) })
                "func" -> {
                    val args = typeList()
                    expect("->")
                    val results = typeList()
                    val annotations = mutableListOf<String>()
                    while (peek() in FUNC_ANNOTATIONS) annotations.add(next())
                    DidType.Func(args, results, annotations)
                }
                "blob" -> DidType.Vec(DidType.Prim("nat8"))
                in primitives -> DidType.Prim(token)
                else -> DidType.Ref(token)
            }

            /**
             * `{ name : type; name; ... }`: a variant's case may have no type. In a record a member without a name is a
             * type, numbered by its place: `record { text; text }` has the members 0 and 1.
             */
            fun members(numbered: Boolean): List<Pair<String, DidType?>> {
                expect("{")
                val list = mutableListOf<Pair<String, DidType?>>()
                while (peek() != "}") {
                    if (numbered && t.getOrNull(i + 1) != ":") {
                        list.add(list.size.toString() to type())
                    } else {
                        val name = next().trim('"')
                        list.add(name to if (peek() == ":") { next(); type() } else null)
                    }
                    if (peek() == ";") next()
                }
                expect("}")
                return list
            }
        }
    }
}

/**
 * Builds Candid messages from `.did` types, independently of the app's own encoder, so a test can check what the app
 * sends and feed it what the canister would answer. [overrides] replace the sample value of a record field by name.
 */
class DidCodec(private val did: DidFile) {
    /** A sample value for [type]. For variants, [case] picks the case by name (default: the first). */
    fun sample(type: DidType, overrides: Map<String, CandidValue> = emptyMap(), case: Map<String, String> = emptyMap(), name: String = ""): CandidValue =
        when (val t = did.resolve(type)) {
            is DidType.Prim -> when (t.name) {
                "nat", "nat8", "nat16", "nat32", "nat64", "int", "int8", "int16", "int32", "int64" -> CandidValue.nat(7)
                "text" -> CandidValue.Text("sample")
                "bool" -> CandidValue.Bool(true)
                "principal" -> CandidValue.Principal(Principal.ANONYMOUS)
                "null" -> CandidValue.Null
                else -> error("No sample for ${t.name}")
            }
            is DidType.Vec -> if (did.resolve(t.inner) == DidType.Prim("nat8")) CandidValue.Blob(ByteArray(32) { it.toByte() })
            else CandidValue.Vec(List(2) { sample(t.inner, overrides, case) })
            is DidType.Opt -> CandidValue.Opt(sample(t.inner, overrides, case))
            is DidType.Rec -> CandidValue.Record(t.fields.associate { (field, type) -> DidFile.memberId(field) to (overrides[field] ?: sample(type, overrides, case, field)) })
            is DidType.Var -> {
                val chosen = case[name] ?: t.cases.first().first
                val payload = t.cases.first { it.first == chosen }.second
                CandidValue.Variant(Candid.idHash(chosen), sample(payload, overrides, case, chosen))
            }
            else -> error("Cannot sample $t")
        }

    /** The Candid message for [values] of [types]. */
    fun encode(types: List<DidType>, values: List<CandidValue>): ByteArray {
        val table = mutableListOf<ByteArray>()
        val keys = mutableListOf<String>()
        fun code(type: DidType): Long {
            fun entry(key: String, bytes: () -> ByteArray): Long {
                val existing = keys.indexOf(key)
                if (existing >= 0) return existing.toLong()
                val encoded = bytes()
                keys.add(key); table.add(encoded)
                return (table.size - 1).toLong()
            }
            return when (val t = did.resolve(type)) {
                is DidType.Prim -> mapOf("nat" to -3L, "int" to -4L, "nat8" to -5L, "nat16" to -6L, "nat32" to -7L, "nat64" to -8L, "text" to -15L, "bool" to -2L, "principal" to -24L, "null" to -1L)[t.name]!!
                is DidType.Vec -> { val inner = code(t.inner); entry("vec$inner") { Candid.sleb(Candid.VEC) + Candid.sleb(inner) } }
                is DidType.Opt -> { val inner = code(t.inner); entry("opt$inner") { Candid.sleb(Candid.OPT) + Candid.sleb(inner) } }
                is DidType.Rec -> {
                    // The members are walked in the order of their ids, as they stand on the wire: an encoder that walks a
                    // type the same way then writes the same type table, and the two messages can be compared byte for byte.
                    val fields = t.fields.map { (n, ft) -> DidFile.memberId(n) to ft }.sortedBy { it.first }.map { (id, ft) -> id to code(ft) }
                    entry("rec" + fields) { Candid.sleb(Candid.RECORD) + Leb128.encode(fields.size.toLong()) + fields.fold(ByteArray(0)) { a, (id, c) -> a + Leb128.encode(id) + Candid.sleb(c) } }
                }
                is DidType.Var -> {
                    val cases = t.cases.map { (n, ct) -> Candid.idHash(n) to code(ct) }.sortedBy { it.first }
                    entry("var" + cases) { Candid.sleb(Candid.VARIANT) + Leb128.encode(cases.size.toLong()) + cases.fold(ByteArray(0)) { a, (id, c) -> a + Leb128.encode(id) + Candid.sleb(c) } }
                }
                is DidType.Func -> {
                    val args = t.args.map(::code)
                    val results = t.results.map(::code)
                    val annotations = t.annotations.map { listOf("query", "oneway", "composite_query").indexOf(it) + 1 }
                    fun codes(list: List<Long>) = Leb128.encode(list.size.toLong()) + list.fold(ByteArray(0)) { a, c -> a + Candid.sleb(c) }
                    entry("func$args$results$annotations") { Candid.sleb(-22) + codes(args) + codes(results) + Leb128.encode(annotations.size.toLong()) + annotations.map { it.toByte() }.toByteArray() }
                }
                else -> error("Cannot encode $t")
            }
        }
        val argCodes = types.map(::code)
        val out = ByteArrayOutputStream()
        out.write("DIDL".toByteArray())
        out.write(Leb128.encode(table.size.toLong())); table.forEach(out::write)
        out.write(Leb128.encode(argCodes.size.toLong())); argCodes.forEach { out.write(Candid.sleb(it)) }
        types.zip(values).forEach { (type, value) -> writeValue(out, type, value) }
        return out.toByteArray()
    }

    private fun writeValue(out: ByteArrayOutputStream, type: DidType, value: CandidValue) {
        when (val t = did.resolve(type)) {
            is DidType.Prim -> when (t.name) {
                "nat8" -> out.write(fixed((value as CandidValue.Num).value, 1))
                "nat16" -> out.write(fixed((value as CandidValue.Num).value, 2))
                "nat32" -> out.write(fixed((value as CandidValue.Num).value, 4))
                "nat64" -> out.write(fixed((value as CandidValue.Num).value, 8))
                "nat" -> out.write(Leb128.encode((value as CandidValue.Num).value))
                "text" -> (value as CandidValue.Text).value.toByteArray().let { out.write(Leb128.encode(it.size.toLong())); out.write(it) }
                "bool" -> out.write(if ((value as CandidValue.Bool).value) 1 else 0)
                "principal" -> (value as CandidValue.Principal).value.bytes.let { out.write(1); out.write(Leb128.encode(it.size.toLong())); out.write(it) }
                "null" -> Unit
                else -> error("Cannot write ${t.name}")
            }
            is DidType.Vec ->
                if (value is CandidValue.Blob) { out.write(Leb128.encode(value.value.size.toLong())); out.write(value.value) }
                else (value as CandidValue.Vec).let { v -> out.write(Leb128.encode(v.items.size.toLong())); v.items.forEach { writeValue(out, t.inner, it) } }
            is DidType.Opt -> (value as CandidValue.Opt).value.let { if (it == null) out.write(0) else { out.write(1); writeValue(out, t.inner, it) } }
            is DidType.Rec -> t.fields.sortedBy { DidFile.memberId(it.first) }.forEach { (n, ft) -> writeValue(out, ft, (value as CandidValue.Record).fields.getValue(DidFile.memberId(n))) }
            is DidType.Var -> {
                val sorted = t.cases.sortedBy { Candid.idHash(it.first) }
                val v = value as CandidValue.Variant
                val index = sorted.indexOfFirst { Candid.idHash(it.first) == v.id }
                out.write(Leb128.encode(index.toLong()))
                writeValue(out, sorted[index].second, v.value)
            }
            else -> error("Cannot write $t")
        }
    }

    private fun fixed(value: BigInteger, size: Int) = ByteArray(size) { value.shiftRight(8 * it).toInt().toByte() }
}
