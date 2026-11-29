package org.smartsocialcontracts.passportproof.core.flow

import java.math.BigInteger

/**
 * The inputs of one circuit run, as the JSON the prover reads (Noir's ABI input format): an object of the circuit's
 * `main` parameters by name. Integers and fields are decimal strings, byte arrays are arrays of numbers, arrays of
 * fields are arrays of decimal strings, and a `str<N>` is a string. Compact, with the parameters in the order they were
 * added, so that the same inputs always give the same bytes.
 */
class NoirInputs {
    private val values = LinkedHashMap<String, String>()

    /** An integer or a field. */
    fun number(name: String, value: BigInteger) = add(name, quote(value.toString())).also { require(value.signum() >= 0) { "$name is negative" } }
    fun number(name: String, value: Long) = number(name, BigInteger.valueOf(value))
    fun text(name: String, value: String) = add(name, quote(value))
    fun bytes(name: String, value: ByteArray) = add(name, value.joinToString(",", "[", "]") { (it.toInt() and 0xFF).toString() })
    fun numbers(name: String, value: List<BigInteger>) = add(name, value.joinToString(",", "[", "]") { quote(it.toString()) })

    fun toJson(): String = values.entries.joinToString(",", "{", "}") { (name, json) -> "${quote(name)}:$json" }

    private fun add(name: String, json: String): NoirInputs {
        require(values.put(name, json) == null) { "$name is given twice" }
        return this
    }

    private fun quote(text: String): String {
        val out = StringBuilder("\"")
        for (c in text) {
            when {
                c == '"' || c == '\\' -> out.append('\\').append(c)
                c < ' ' -> out.append("\\u%04x".format(c.code))
                else -> out.append(c)
            }
        }
        return out.append('"').toString()
    }
}
