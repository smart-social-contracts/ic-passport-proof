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

/** The circuit that answers a request for this document (protocol section 5): one per Active Authentication algorithm. */
object RequestCircuits {
    fun forChip(chip: ChipData): String {
        if (chip.activeAuth !is ActiveAuthOutcome.Done) return "request_noaa"
        val key = try {
            SignerKey.fromDg15(checkNotNull(chip.dg15))
        } catch (e: SodException) {
            throw ProverException("This document's chip key could not be read: ${e.message}", e)
        }
        // Only RSA Active Authentication has a circuit so far; ECDSA ones are named request_aa_ecdsa_<curve> (protocol section 6).
        return if (key is SignerKey.Rsa) "request_aa_rsa" else "request_aa_ecdsa_${key.algorithm}"
    }
}
