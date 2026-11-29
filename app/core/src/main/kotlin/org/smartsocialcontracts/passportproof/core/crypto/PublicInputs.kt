package org.smartsocialcontracts.passportproof.core.crypto

import org.smartsocialcontracts.passportproof.core.protocol.Protocol
import java.math.BigInteger

/**
 * Public inputs of the circuits: 32-byte big-endian words in a fixed order, the `public_inputs` blob of a `Proof`
 * (protocol section 8). A port of crypto-py/ipp_crypto/public_inputs.py; circuits/PUBLIC_INPUTS.md has the order per
 * circuit once the circuits are compiled.
 */
object PublicInputs {
    /** One layout per circuit family; a circuit id is the family name, an underscore and the algorithm it handles. */
    private val layouts = listOf(
        "reg_dsc" to listOf("csca_root", "comm_1"),
        "reg_sod" to listOf("comm_1", "comm_2"),
        "reg_dg" to listOf("comm_2", "leaf"),
        "request" to listOf(
            "tree_root", "scope_id", "binding_hi", "binding_lo", "current_date", "mask", "min_age", "nullifier", "nationality", "chip_auth",
        ),
    )

    // Values of the `chip_auth` public input (protocol section 4)
    const val CHIP_AUTH_NONE_UNSUPPORTED = 0
    const val CHIP_AUTH_AA_FRESH = 1
    const val CHIP_AUTH_AA_SKIPPED = 2

    /** The names of a circuit's public inputs, in order. */
    fun layout(circuitId: String): List<String> =
        layouts.firstOrNull { (family, _) -> circuitId.startsWith("${family}_") }?.second
            ?: throw IllegalArgumentException("Unknown circuit: $circuitId")

    fun pack(circuitId: String, values: Map<String, BigInteger>): ByteArray {
        val names = layout(circuitId)
        require(values.keys == names.toSet()) { "$circuitId takes exactly: ${names.joinToString(", ")}" }
        return names.fold(ByteArray(0)) { acc, name -> acc + word(Poseidon2.checkField(values.getValue(name))) }
    }

    /** Decodes the words of [circuitId]. Rejects a wrong length and any word that is not below the field modulus. */
    fun parse(circuitId: String, data: ByteArray): Map<String, BigInteger> {
        val names = layout(circuitId)
        require(data.size == 32 * names.size) { "$circuitId has ${names.size} public inputs" }
        val words = names.indices.map { BigInteger(1, data.copyOfRange(32 * it, 32 * it + 32)) }
        require(words.all { it < Poseidon2.FIELD_MODULUS }) { "A public input is not a field element" }
        return names.zip(words).toMap()
    }

    /** The disclosed nationality as its three letters, or null when it was not asked (value 0). */
    fun nationalityText(value: BigInteger): String? {
        if (value.signum() == 0) return null
        require(value.signum() > 0 && value.bitLength() <= 24) { "Nationality is three bytes" }
        return String(Protocol.u256be(value).copyOfRange(29, 32), Charsets.US_ASCII)
    }

    private fun word(value: BigInteger) = Protocol.u256be(value)
}
