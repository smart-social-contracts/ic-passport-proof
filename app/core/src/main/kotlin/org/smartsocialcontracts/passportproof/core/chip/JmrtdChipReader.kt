package org.smartsocialcontracts.passportproof.core.chip

import net.sf.scuba.smartcards.CardService
import net.sf.scuba.smartcards.CardServiceException
import org.jmrtd.BACKey
import org.jmrtd.PACEKeySpec
import org.jmrtd.PassportService
import org.jmrtd.lds.CardAccessFile
import org.jmrtd.lds.PACEInfo
import org.jmrtd.lds.SODFile
import org.jmrtd.lds.icao.DG15File
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException

/**
 * One attempt to read a chip with JMRTD, on a card connection that is already open. [NfcChipReader] repeats attempts.
 * The order is the usual one: PACE if EF.CardAccess offers it, else BAC; then EF.COM, EF.SOD, EF.DG1, EF.DG15 (and
 * EF.DG14) if the SOD lists it, then Active Authentication. EF.DG2 (the photo) is read last, and only when the caller
 * asks for it (R9: the user turned "Show photo" on for the document); every other file stays unread.
 */
internal object JmrtdChipReader {
    fun readOnce(
        card: CardService,
        key: MrzKey,
        aaChallenge: ByteArray?,
        withPhoto: Boolean,
        blockSize: Int,
        onEvent: (ChipEvent) -> Unit,
    ): ChipData {
        require(aaChallenge == null || aaChallenge.size == 8) { "The AA challenge has 8 bytes" }
        val maxTransceive = if (card.isExtendedAPDULengthSupported) PassportService.EXTENDED_MAX_TRANSCEIVE_LENGTH else PassportService.NORMAL_MAX_TRANSCEIVE_LENGTH
        val service = PassportService(card, maxTransceive, blockSize, true, true)
        try {
            onEvent(ChipEvent.Step(ReadStep.CONNECTING))
            service.open()
            onEvent(ChipEvent.Step(ReadStep.UNLOCKING))
            val access = unlock(service, card, key)

            onEvent(ChipEvent.Step(ReadStep.READING_COM))
            val com = readFile(service, PassportService.EF_COM, blockSize)
            onEvent(ChipEvent.Step(ReadStep.READING_SOD))
            val sod = readFile(service, PassportService.EF_SOD, blockSize)
            onEvent(ChipEvent.Step(ReadStep.READING_DG1))
            val dg1 = readFile(service, PassportService.EF_DG1, blockSize)

            // The SOD, which the state signed, is the authority on whether the document has Active Authentication.
            val listed = SODFile(ByteArrayInputStream(sod)).dataGroupHashes.keys
            var dg15: ByteArray? = null
            var dg14: ByteArray? = null
            var outcome: ActiveAuthOutcome = ActiveAuthOutcome.NotSupported
            if (DG15_TAG_NUMBER in listed) {
                onEvent(ChipEvent.Step(ReadStep.READING_DG15))
                dg15 = readFile(service, PassportService.EF_DG15, blockSize)
                // DG14 names the hash an ECDSA key signs with. It holds no personal data.
                if (DG14_TAG_NUMBER in listed) dg14 = readFile(service, PassportService.EF_DG14, blockSize)
                outcome = if (aaChallenge == null) ActiveAuthOutcome.Skipped else {
                    onEvent(ChipEvent.Step(ReadStep.ACTIVE_AUTHENTICATION))
                    activeAuthentication(service, card, dg15, aaChallenge)
                }
            }
            val photo = if (withPhoto) readPhoto(service, card, DG2_TAG_NUMBER in listed, blockSize, onEvent) else PhotoOutcome.NotAsked
            onEvent(ChipEvent.Step(ReadStep.DONE))
            return ChipData(com, sod, dg1, dg15, access, outcome, dg14, photo)
        } catch (e: ChipException) {
            throw e
        } catch (e: CardServiceException) {
            throw classify(e, card)
        } catch (e: IOException) {
            throw classify(e, card)
        } finally {
            service.close()
        }
    }

    /** PACE with the CAN or the MRZ if the document offers it, BAC otherwise or if PACE fails for a reason other than a lost link. */
    private fun unlock(service: PassportService, card: CardService, key: MrzKey): AccessMethod {
        val bacKey = BACKey(key.documentNumber, key.birthDate, key.expiryDate)
        val paceInfo = try {
            CardAccessFile(service.getInputStream(PassportService.EF_CARD_ACCESS, PassportService.DEFAULT_MAX_BLOCKSIZE))
                .securityInfos.filterIsInstance<PACEInfo>().firstOrNull()
        } catch (e: Exception) {
            if (card.isConnectionLost(e)) throw classify(e, card)
            null // no EF.CardAccess: an older document
        }
        if (paceInfo != null) {
            try {
                val secret = if (key.can != null) PACEKeySpec.createCANKey(key.can) else PACEKeySpec.createMRZKey(bacKey)
                service.doPACE(secret, paceInfo.objectIdentifier, PACEInfo.toParameterSpec(paceInfo.parameterId), paceInfo.parameterId)
                service.sendSelectApplet(true)
                return AccessMethod.PACE
            } catch (e: Exception) {
                if (card.isConnectionLost(e)) throw classify(e, card)
                // Fall through to BAC. A document that offers PACE usually accepts BAC too.
            }
        }
        try {
            service.sendSelectApplet(false)
            service.doBAC(bacKey)
            return AccessMethod.BAC
        } catch (e: Exception) {
            if (card.isConnectionLost(e)) throw classify(e, card)
            throw ChipException(ChipFailure.ACCESS_DENIED, "The chip did not accept the document number and dates. Check what you typed.", e)
        }
    }

    private fun activeAuthentication(service: PassportService, card: CardService, dg15: ByteArray, challenge: ByteArray): ActiveAuthOutcome =
        try {
            val publicKey = DG15File(ByteArrayInputStream(dg15)).publicKey ?: return ActiveAuthOutcome.Failed("The chip's AA key could not be read")
            ActiveAuthOutcome.Done(challenge, service.doAA(publicKey, null, null, challenge).response)
        } catch (e: Exception) {
            if (card.isConnectionLost(e)) throw classify(e, card)
            ActiveAuthOutcome.Failed("The chip did not answer the challenge")
        }

    /**
     * EF.DG2, 15 to 60 KB on most passports, read in the same blocks as the small files. It is last, so that a chip that
     * will not give it costs the photo and nothing else. A lost link or a timeout still fails the read, so that the
     * retries (longer timeouts, smaller blocks) apply to it as to every file.
     */
    private fun readPhoto(service: PassportService, card: CardService, listed: Boolean, blockSize: Int, onEvent: (ChipEvent) -> Unit): PhotoOutcome {
        if (!listed) return PhotoOutcome.Failed("The document lists no photo")
        onEvent(ChipEvent.Step(ReadStep.READING_PHOTO))
        return try {
            PhotoOutcome.Read(readFile(service, PassportService.EF_DG2, blockSize, MAX_PHOTO_FILE_BYTES))
        } catch (e: Exception) {
            val failure = classify(e, card)
            if (failure.failure == ChipFailure.CONNECTION_LOST || failure.failure == ChipFailure.TIMEOUT) throw failure
            PhotoOutcome.Failed("The chip did not give its photo")
        }
    }

    private fun readFile(service: PassportService, fid: Short, blockSize: Int, maxBytes: Int = Int.MAX_VALUE): ByteArray =
        service.getInputStream(fid, blockSize).use { input ->
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                out.write(buffer, 0, n)
                if (out.size() > maxBytes) throw IOException("The file is larger than $maxBytes bytes")
            }
            out.toByteArray()
        }

    private fun classify(e: Exception, card: CardService): ChipException = when {
        card.isConnectionLost(e) -> ChipException(ChipFailure.CONNECTION_LOST, "The connection to the chip was lost", e)
        e.message.orEmpty().contains("timeout", ignoreCase = true) -> ChipException(ChipFailure.TIMEOUT, "The chip took too long to answer", e)
        else -> ChipException(ChipFailure.OTHER, "Reading the chip failed", e)
    }

    private const val DG2_TAG_NUMBER = 2
    private const val DG14_TAG_NUMBER = 14
    private const val DG15_TAG_NUMBER = 15

    /** Photos on chips are 15 to 60 KB; a file many times that is not one, and reading it would take minutes. */
    private const val MAX_PHOTO_FILE_BYTES = 512 * 1024
}
