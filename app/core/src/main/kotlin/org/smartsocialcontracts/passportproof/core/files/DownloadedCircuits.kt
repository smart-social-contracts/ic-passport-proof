package org.smartsocialcontracts.passportproof.core.files

import org.smartsocialcontracts.passportproof.core.flow.CircuitSelection
import org.smartsocialcontracts.passportproof.core.ic.toHex
import org.smartsocialcontracts.passportproof.core.prover.CircuitSource
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Which circuits are fetched when a document needs some. Fetching exactly those would tell whoever carries the download
 * which algorithms the document uses, and that narrows its country (docs/THREAT_MODEL.md, T16). So:
 *
 * - with any request circuit come all of them (they are small), which says nothing about the chip's key;
 * - with each registration circuit come [OTHERS] more of the same step;
 * - the files are fetched in an order that does not depend on which of them are needed.
 *
 * The others and the order are drawn with [seed], a random value this phone made once, which says nothing about any
 * document. The same document therefore always brings the same files: trying again shows a watcher nothing new.
 * This blurs and does not hide: the circuits a document needs are among those fetched. Fetching all of them hides it.
 */
class Blur(private val seed: ByteArray) {
    fun with(needed: Collection<String>): List<String> = needed.flatMap { id ->
        val step = STEPS.firstOrNull { id in it }.orEmpty()
        if (step == CircuitSelection.REQUEST) step else listOf(id) + (step - id).sortedBy { other -> rank("$id $other") }.take(OTHERS)
    }.distinct().sortedBy(::rank)

    /** A keyed hash: an order that only this phone can work out. */
    private fun rank(text: String): String = Mac.getInstance(HMAC).apply { init(SecretKeySpec(seed, HMAC)) }.doFinal(text.toByteArray()).toHex()

    companion object {
        const val OTHERS = 2
        private const val HMAC = "HmacSHA256"
        private val STEPS = listOf(CircuitSelection.REG_DSC, CircuitSelection.REG_SOD, CircuitSelection.REG_DG, CircuitSelection.REQUEST)
    }
}

/**
 * The compiled circuits. They are not in the APK: the registry of the request serves them, and the app fetches the ones
 * a document needs when it first needs them ([prepare]), keeps them in [store] and reads them from there. [widen] says
 * what is fetched with the circuits a run needs, and in which order: on the phone, [Blur.with]. A file is used only if it
 * hashes to its pin, when it is fetched and again each time it is read.
 */
class DownloadedCircuits(
    private val store: FileStore,
    private val downloader: FileDownloader,
    private val widen: (needed: List<String>) -> List<String>,
    private val pins: Map<String, FilePin> = CircuitPins.ALL,
) : CircuitSource {
    override fun prepare(circuitIds: List<String>, onProgress: (doneBytes: Long, totalBytes: Long) -> Unit) = fetch(widen(circuitIds), onProgress)

    /** Every circuit. After this no document needs a download, so a download can say nothing about a document. */
    fun fetchAll(onProgress: (doneBytes: Long, totalBytes: Long) -> Unit) = fetch(pins.keys.sorted(), onProgress)

    override fun circuit(circuitId: String): ByteArray =
        store.read(pin(circuitId)) ?: throw ProverException("The circuit $circuitId is not on this phone, or its file was damaged. It is fetched again at the next try.")

    private fun fetch(circuitIds: List<String>, onProgress: (Long, Long) -> Unit) {
        val missing = circuitIds.map(::pin).filterNot(store::has)
        val total = missing.sumOf { it.bytes }
        var done = 0L
        for (pin in missing) {
            downloader.fetch(pin, store) { bytes ->
                done += bytes
                onProgress(done, total)
            }
        }
    }

    private fun pin(circuitId: String) = pins[circuitId] ?: throw ProverException("This version of the app has no circuit $circuitId")
}
