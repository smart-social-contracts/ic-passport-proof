package org.smartsocialcontracts.passportproof.core.flow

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

    /** The circuit [request] will use for this document and request: known before the tree is, so that the steps can be listed up front. */
    @Throws(ProverException::class)
    fun requestCircuit(chip: ChipData, request: RequestInfo): String

    @Throws(ProverException::class)
    fun request(chip: ChipData, opening: DocumentOpening, material: RequestMaterial): CircuitCall

    /**
     * The request proof of a document that answers from what the phone keeps of it, with no chip at hand: `request_noaa`,
     * made from the opening alone. It is what [request] gives for a chip that was read but not asked to sign.
     */
    @Throws(ProverException::class)
    fun requestWithoutChip(opening: DocumentOpening, material: RequestMaterial): CircuitCall
}
