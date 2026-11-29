package org.smartsocialcontracts.passportproof.core.flow

import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.protocol.CscaEntry
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import java.math.BigInteger

/** One run of one circuit: which circuit, and its inputs as the prover reads them. */
class CircuitCall(val circuitId: String, val inputsJson: String)

/** Everything a request proof is made from, besides the chip data and the opening. */
class RequestMaterial(
    val request: RequestInfo,
    val treeRoot: BigInteger,
    val leafIndex: Long,
    /** The sibling hashes from the leaf up, as `hash_path`. */
    val hashPath: List<BigInteger>,
    /** Today in UTC as YYYYMMDD: the `current_date` public input. */
    val currentDate: Int,
)

/**
 * Turns what the phone knows into the inputs of the circuits. The private input layout of each circuit is defined by
 * the circuit's `main` (circuits/PUBLIC_INPUTS.md lists the public ones); this is the only place that knows it.
 */
interface WitnessBuilder {
    /** The three registration proofs, in the order `reg_dsc_*`, `reg_sod_*`, `reg_dg_*`. */
    @Throws(ProverException::class)
    fun registration(chip: ChipData, opening: DocumentOpening, trustAnchors: List<CscaEntry>): List<CircuitCall>

    @Throws(ProverException::class)
    fun request(chip: ChipData, opening: DocumentOpening, material: RequestMaterial): CircuitCall
}

/**
 * Stands in until the circuits' `main` functions are final. The phone-side values they need (leaf, nullifier, path,
 * binding, challenge, public inputs) are computed and tested; the field names and array layouts of each circuit's
 * `Prover.toml` are not known yet, and guessing them would produce proofs that fail late and obscurely.
 */
object PendingWitnessBuilder : WitnessBuilder {
    private const val REASON = "Making a proof is not possible in this version: the circuits' input layout is not final yet."

    override fun registration(chip: ChipData, opening: DocumentOpening, trustAnchors: List<CscaEntry>): List<CircuitCall> = throw ProverException(REASON)
    override fun request(chip: ChipData, opening: DocumentOpening, material: RequestMaterial): CircuitCall = throw ProverException(REASON)
}

/** The circuit that answers a request for this document (protocol section 5): one per Active Authentication algorithm. */
object RequestCircuits {
    fun forChip(chip: ChipData): String {
        if (chip.activeAuth !is ActiveAuthOutcome.Done) return "request_noaa"
        val key = org.jmrtd.lds.icao.DG15File(java.io.ByteArrayInputStream(chip.dg15)).publicKey
        return when (key) {
            is java.security.interfaces.RSAPublicKey -> "request_aa_rsa"
            is java.security.interfaces.ECPublicKey -> "request_aa_ecdsa_" + (curveName(key) ?: throw ProverException("This document's chip key uses a curve this version does not know"))
            else -> throw ProverException("This document's chip key type is not supported")
        }
    }

    private fun curveName(key: java.security.interfaces.ECPublicKey): String? {
        val bits = key.params.curve.field.fieldSize
        // Provisional names for the NIST curves; the brainpool and other curves follow when the circuits list them.
        return when (bits) {
            256 -> "p256"
            384 -> "p384"
            521 -> "p521"
            else -> null
        }
    }
}
