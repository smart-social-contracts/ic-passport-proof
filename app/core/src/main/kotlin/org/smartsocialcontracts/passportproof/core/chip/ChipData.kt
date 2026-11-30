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
 * What came of asking the chip for its photo (DG2). It is asked for only for a document whose "Show photo" switch the
 * user turned on (R9, the maintainer's decision of 29 Nov 2026); every other read is [NotAsked].
 */
sealed class PhotoOutcome {
    object NotAsked : PhotoOutcome()

    /** The raw EF.DG2 file. It goes to [ChipChecks] and to the picture decoder, and nowhere else (R1). */
    class Read(val dg2: ByteArray) : PhotoOutcome()

    /** The document lists no photo, or the chip would not give it. The rest of the read is not affected. */
    class Failed(val reason: String) : PhotoOutcome()
}

/**
 * What the proof needs from the chip, as the raw files the chip returned, and the photo's file if it was asked for.
 * The circuits parse these bytes (not the photo's); the phone only checks them ([ChipChecks]). Never store or send
 * this (R1).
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
    val photo: PhotoOutcome = PhotoOutcome.NotAsked,
) {
    /** The same read without its photo: the proof does not need DG2, so it is let go as soon as it has been used (R1, R9). */
    fun withoutPhoto() = ChipData(com, sod, dg1, dg15, access, activeAuth, dg14)
}
