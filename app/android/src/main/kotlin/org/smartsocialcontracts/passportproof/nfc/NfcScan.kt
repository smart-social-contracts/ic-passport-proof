package org.smartsocialcontracts.passportproof.nfc

import android.app.Activity
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.os.Build
import android.os.Bundle
import net.sf.scuba.smartcards.CardService
import net.sf.scuba.smartcards.IsoDepCardService
import org.smartsocialcontracts.passportproof.core.chip.CardConnector
import org.smartsocialcontracts.passportproof.core.chip.ChipAccessKey
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.chip.ChipEvent
import org.smartsocialcontracts.passportproof.core.chip.ChipException
import org.smartsocialcontracts.passportproof.core.chip.ChipFailure
import org.smartsocialcontracts.passportproof.core.chip.NfcChipReader
import java.io.IOException
import java.util.concurrent.ExecutorService

/** Why NFC cannot be used right now. */
enum class NfcState { READY, DISABLED, ABSENT }

/**
 * Waits for a document to touch the phone and reads it. Reader mode takes the NFC radio for this app only, with no
 * platform sounds and no NDEF check, which would only delay the chip. The read itself runs on [worker].
 */
class NfcScan(private val activity: Activity, private val worker: ExecutorService) {
    interface Listener {
        fun onEvent(event: ChipEvent)
        fun onResult(result: Result<ChipData>)
    }

    private val adapter: NfcAdapter? = NfcAdapter.getDefaultAdapter(activity)

    fun state(): NfcState = when {
        adapter == null -> NfcState.ABSENT
        !adapter.isEnabled -> NfcState.DISABLED
        else -> NfcState.READY
    }

    /** Where this phone's NFC antenna is, if the phone says so. Android can tell from version 14 on; many phones still do not. */
    fun antenna(): AntennaSpot? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return null
        val info = try {
            adapter?.nfcAntennaInfo
        } catch (e: UnsupportedOperationException) {
            null
        } ?: return null
        val first = info.availableNfcAntennas.firstOrNull() ?: return null
        return AntennaSpot.of(info.deviceWidth, info.deviceHeight, first.locationX, first.locationY)
    }

    /** Starts listening. The first document that offers IsoDep is read; call [stop] when the screen goes away. */
    fun start(key: ChipAccessKey, aaChallenge: ByteArray?, withPhoto: Boolean, listener: Listener) {
        val flags = NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK or NfcAdapter.FLAG_READER_NO_PLATFORM_SOUNDS
        // A longer pause between the platform's presence checks, which would otherwise interrupt long exchanges.
        val extras = Bundle().apply { putInt(NfcAdapter.EXTRA_READER_PRESENCE_CHECK_DELAY, 1000) }
        adapter?.enableReaderMode(activity, { tag -> worker.execute { read(tag, key, aaChallenge, withPhoto, listener) } }, flags, extras)
    }

    fun stop() {
        adapter?.disableReaderMode(activity)
    }

    private fun read(tag: Tag, key: ChipAccessKey, aaChallenge: ByteArray?, withPhoto: Boolean, listener: Listener) {
        val result = try {
            Result.success(NfcChipReader(IsoDepConnector(tag)).read(key, aaChallenge, withPhoto, listener::onEvent))
        } catch (e: ChipException) {
            Result.failure(e)
        }
        listener.onResult(result)
    }

    private class IsoDepConnector(private val tag: Tag) : CardConnector {
        override fun connect(timeoutMs: Int): CardService {
            val isoDep = IsoDep.get(tag) ?: throw ChipException(ChipFailure.UNSUPPORTED)
            try {
                if (!isoDep.isConnected) isoDep.connect()
                isoDep.timeout = timeoutMs
            } catch (e: IOException) {
                throw ChipException(ChipFailure.CONNECTION_LOST, cause = e)
            }
            return IsoDepCardService(isoDep)
        }
    }
}
