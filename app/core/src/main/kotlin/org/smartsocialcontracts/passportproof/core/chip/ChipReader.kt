package org.smartsocialcontracts.passportproof.core.chip

import org.smartsocialcontracts.passportproof.core.mrz.MrzKey

/** Why reading failed, which decides whether trying again can help. */
enum class ChipFailure(val retryable: Boolean) {
    /** The document moved away or the radio link broke. Holding it still usually fixes this. */
    CONNECTION_LOST(true),
    TIMEOUT(true),
    /** The chip refused the key: wrong document number or dates, or a wrong CAN. Retrying with the same key cannot help. */
    ACCESS_DENIED(false),
    /** The chip does something this app cannot do, for example an unknown LDS or a file it cannot parse. */
    UNSUPPORTED(false),
    OTHER(true),
}

/** The screen has a sentence for each [failure], in every language; the message is for a developer reading a stack trace. */
class ChipException(val failure: ChipFailure, message: String = failure.name, cause: Throwable? = null) : Exception(message, cause)

/** What the screen shows while the chip is read. */
sealed class ChipEvent {
    data class Step(val step: ReadStep) : ChipEvent()
    data class Retrying(val attempt: Int, val maxAttempts: Int, val failure: ChipFailure) : ChipEvent()
}

enum class ReadStep { CONNECTING, UNLOCKING, READING_COM, READING_SOD, READING_DG1, READING_DG15, ACTIVE_AUTHENTICATION, READING_PHOTO, DONE }

/**
 * Reads the passport chip. The app uses [NfcChipReader] on the phone; tests use a replay of a synthetic chip.
 * Blocking: call it from a background thread.
 */
interface ChipReader {
    /**
     * Unlocks the document with [key], reads EF.COM, EF.SOD, EF.DG1 and, if the SOD lists it, EF.DG15 (with EF.DG14), and answers
     * [aaChallenge] (8 bytes) if the document supports Active Authentication. A null challenge skips AA. EF.DG2, the photo,
     * is read last and only if [withPhoto] is true (R9): the user turned "Show photo" on for this document.
     */
    @Throws(ChipException::class)
    fun read(key: MrzKey, aaChallenge: ByteArray?, withPhoto: Boolean = false, onEvent: (ChipEvent) -> Unit): ChipData
}
