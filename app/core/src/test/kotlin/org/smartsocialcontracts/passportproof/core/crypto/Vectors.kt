package org.smartsocialcontracts.passportproof.core.crypto

import org.smartsocialcontracts.passportproof.core.ic.hexToBytes
import java.io.File
import java.math.BigInteger

/**
 * The results of the Noir functions for fixed inputs, shared with the Python reference (crypto-py/tests/vectors/noir.json,
 * written by circuits/vectors/generate.py from `nargo execute`). The Kotlin code is checked against these, not against itself.
 */
object Vectors {
    private val document: Map<*, *> = MiniJson.parse(
        File(requireNotNull(System.getProperty("repo.root")), "crypto-py/tests/vectors/noir.json").readText(),
    ) as Map<*, *>

    private val inputs = document["inputs"] as Map<*, *>
    private val outputs = document["outputs"] as Map<*, *>

    private val byteKeys = setOf(
        "rsa_4096_key", "p384_key", "tbs_certificate", "dg1", "e_content", "signed_attributes",
        "sod_signature_rsa_2048", "sod_signature_p256", "dg15",
    )

    fun field(value: Any?): BigInteger = BigInteger((value as String).removePrefix("0x"), 16)

    fun input(name: String): Any? = inputs[name]
    fun output(name: String): Any? = outputs[name]

    fun bytes(name: String): ByteArray {
        require(name in byteKeys) { "$name is not a byte string" }
        return (inputs[name] as String).hexToBytes()
    }

    fun fields(name: String): List<BigInteger> = (inputs[name] as List<*>).map(::field)
    fun outputField(name: String): BigInteger = field(outputs[name])
    fun outputFields(name: String): List<BigInteger> = (outputs[name] as List<*>).map(::field)
    fun inputField(name: String): BigInteger = field(inputs[name])
}

/** Just enough JSON for the vector files: objects, arrays and strings. */
object MiniJson {
    fun parse(text: String): Any? = Parser(text).run { skip(); value().also { skip(); check(i == s.length) } }

    private class Parser(val s: String) {
        var i = 0
        fun skip() { while (i < s.length && s[i].isWhitespace()) i++ }
        fun value(): Any? {
            skip()
            return when (s[i]) {
                '{' -> obj()
                '[' -> arr()
                '"' -> str()
                else -> {
                    val start = i
                    while (i < s.length && s[i] !in ",]} \n\r\t") i++
                    s.substring(start, i)
                }
            }
        }
        fun obj(): Map<String, Any?> {
            val map = linkedMapOf<String, Any?>()
            i++; skip()
            if (s[i] == '}') { i++; return map }
            while (true) {
                skip(); val key = str(); skip(); check(s[i++] == ':')
                map[key] = value(); skip()
                if (s[i] == ',') { i++; continue }
                check(s[i++] == '}'); return map
            }
        }
        fun arr(): List<Any?> {
            val list = mutableListOf<Any?>()
            i++; skip()
            if (s[i] == ']') { i++; return list }
            while (true) {
                list.add(value()); skip()
                if (s[i] == ',') { i++; continue }
                check(s[i++] == ']'); return list
            }
        }
        fun str(): String {
            check(s[i++] == '"')
            val out = StringBuilder()
            while (s[i] != '"') {
                if (s[i] == '\\') { i++; out.append(s[i]) } else out.append(s[i])
                i++
            }
            i++
            return out.toString()
        }
    }
}
