package org.smartsocialcontracts.passportproof.core.chip

import net.sf.scuba.smartcards.CardService
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey

/** Opens a connection to the chip on the phone's NFC radio (the Android side implements this over IsoDep). */
fun interface CardConnector {
    /** Connects with a transceive timeout of [timeoutMs]. Throws [ChipException] if the document is gone. */
    @Throws(ChipException::class)
    fun connect(timeoutMs: Int): CardService
}

/**
 * How reading is repeated when the radio link is flaky: each attempt starts from a fresh connection (secure
 * messaging cannot resume), with a longer timeout and smaller reads than the one before. The numbers follow
 * what a field-tested reader of this kind does: start at 8 seconds, grow by half each time, cap at 20.
 */
class RetryPolicy(
    val maxAttempts: Int = 3,
    private val baseTimeoutMs: Int = 8_000,
    private val maxTimeoutMs: Int = 20_000,
    private val blockSizes: List<Int> = listOf(224, 160, 112),
    private val baseDelayMs: Long = 300,
) {
    fun timeoutMs(attempt: Int): Int = minOf(baseTimeoutMs + (attempt - 1) * baseTimeoutMs / 2, maxTimeoutMs)
    fun blockSize(attempt: Int): Int = blockSizes[minOf(attempt - 1, blockSizes.size - 1)]
    fun delayMs(attempt: Int): Long = baseDelayMs * attempt
}

/** One try at reading the chip on an open connection. Tests replace it; the app uses [JmrtdChipReader]. */
typealias ReadAttempt = (card: CardService, key: MrzKey, aaChallenge: ByteArray?, withPhoto: Boolean, blockSize: Int, onEvent: (ChipEvent) -> Unit) -> ChipData

/** Reads the chip over a [CardConnector], retrying the whole session on failures that holding still can fix. */
class NfcChipReader(
    private val connector: CardConnector,
    private val policy: RetryPolicy = RetryPolicy(),
    private val sleep: (Long) -> Unit = { Thread.sleep(it) },
    private val attempt: ReadAttempt = JmrtdChipReader::readOnce,
) : ChipReader {
    override fun read(key: MrzKey, aaChallenge: ByteArray?, withPhoto: Boolean, onEvent: (ChipEvent) -> Unit): ChipData {
        var number = 1
        while (true) {
            try {
                val card = connector.connect(policy.timeoutMs(number))
                try {
                    return attempt(card, key, aaChallenge, withPhoto, policy.blockSize(number), onEvent)
                } finally {
                    closeQuietly(card)
                }
            } catch (e: ChipException) {
                if (!e.failure.retryable || number >= policy.maxAttempts) throw e
                onEvent(ChipEvent.Retrying(number, policy.maxAttempts, e.failure))
                sleep(policy.delayMs(number))
                number++
            }
        }
    }

    private fun closeQuietly(card: CardService) {
        try {
            card.close()
        } catch (e: RuntimeException) {
            // The document may already be gone; nothing to do.
        }
    }
}
