package org.smartsocialcontracts.passportproof.core.chip

/** How the chip was unlocked. PACE is preferred, BAC is the fallback for older documents. */
enum class AccessMethod { PACE, BAC }

/** What happened with Active Authentication, the only chip proof a third party can check (docs/phase0/aa-ca.md). */
sealed class ActiveAuthOutcome {
    /** The SOD lists no DG15, so the document cannot do AA. The request circuit reports `none_unsupported`. */
    object NotSupported : ActiveAuthOutcome()

    /** The document has DG15 but no challenge was given, so AA was not run. */
    object Skipped : ActiveAuthOutcome()

    /** The chip signed [challenge]; [response] is its signature, a private input of the proof. It must never leave the phone. */
    class Done(val challenge: ByteArray, val response: ByteArray) : ActiveAuthOutcome()

    /** The document has DG15 but the chip would not answer, for example a long key on a phone without extended APDUs. */
    class Failed(val reason: String) : ActiveAuthOutcome()
}

/**
 * What the proof needs from the chip, as the raw files the chip returned (R9: no DG2, the photo is never read).
 * The circuits parse these bytes; the phone only checks them ([ChipChecks]). Never store or send this (R1).
 */
class ChipData(
    val com: ByteArray,
    val sod: ByteArray,
    val dg1: ByteArray,
    /** Null if the SOD lists no DG15. */
    val dg15: ByteArray?,
    val access: AccessMethod,
    val activeAuth: ActiveAuthOutcome,
    /** Null unless the document has DG15 and the SOD lists DG14: a chip with an ECDSA key names the hash of its signatures there. */
    val dg14: ByteArray? = null,
)
