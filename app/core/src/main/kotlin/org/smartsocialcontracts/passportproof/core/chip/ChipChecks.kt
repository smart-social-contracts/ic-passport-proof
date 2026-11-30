package org.smartsocialcontracts.passportproof.core.chip

import org.jmrtd.lds.SODFile
import org.jmrtd.lds.icao.DG15File
import java.io.ByteArrayInputStream
import java.io.IOException
import java.security.MessageDigest

/** What does not hang together in what was read. The screen has a sentence for each, in every language. */
enum class ChipProblem {
    SECURITY_FILE_UNREADABLE,
    UNKNOWN_HASH,
    /** DG1 does not match its hash in the SOD: a bad read or a damaged document. */
    DATA_MISMATCH,
    /** DG15 does not match its hash in the SOD. */
    KEY_MISMATCH,
    /** The SOD lists DG15 but it was not read. */
    KEY_NOT_READ,
    /** DG14 does not match its hash in the SOD. */
    SETTINGS_MISMATCH,
    /** The chip's answer to the challenge does not verify under its key. */
    ANSWER_INVALID,
    /** The photo (DG2) does not match its hash in the SOD: a bad read of a long file, or a damaged document. */
    PHOTO_MISMATCH,
}

/**
 * Sanity checks on what was read, done on the phone so that a bad read or a damaged document is caught in seconds
 * instead of after the proof. The signature chain from the state's certificate down to the SOD is checked inside the
 * proof, not here: the phone holds no trust anchors (docs/design/protocol.md section 2).
 */
object ChipChecks {
    /**
     * True if the photo [chip] holds is the file whose hash the SOD lists for DG2; false if it holds none. The picture decoder
     * is handed a photo only after this (`FacePhotos`), whoever asks and whatever was checked before.
     */
    fun photoMatchesSod(chip: ChipData): Boolean {
        val photo = chip.photo as? PhotoOutcome.Read ?: return false
        val sod = try {
            SODFile(ByteArrayInputStream(chip.sod))
        } catch (e: IOException) {
            return false
        } catch (e: RuntimeException) {
            return false
        }
        val digest = try {
            MessageDigest.getInstance(sod.digestAlgorithm)
        } catch (e: java.security.NoSuchAlgorithmException) {
            return false
        }
        return sod.dataGroupHashes[2]?.contentEquals(digest.digest(photo.dg2)) == true
    }

    /** An empty list means the data hangs together. */
    fun problems(data: ChipData): List<ChipProblem> {
        val sod = try {
            SODFile(ByteArrayInputStream(data.sod))
        } catch (e: IOException) {
            return listOf(ChipProblem.SECURITY_FILE_UNREADABLE)
        } catch (e: RuntimeException) {
            return listOf(ChipProblem.SECURITY_FILE_UNREADABLE)
        }
        val problems = mutableListOf<ChipProblem>()
        val hashes = sod.dataGroupHashes
        val digest = try {
            MessageDigest.getInstance(sod.digestAlgorithm)
        } catch (e: java.security.NoSuchAlgorithmException) {
            return listOf(ChipProblem.UNKNOWN_HASH)
        }
        fun matches(number: Int, file: ByteArray?): Boolean = file != null && hashes[number]?.contentEquals(digest.digest(file)) == true

        if (!matches(1, data.dg1)) problems.add(ChipProblem.DATA_MISMATCH)
        if (data.dg15 != null && !matches(15, data.dg15)) problems.add(ChipProblem.KEY_MISMATCH)
        if (data.dg15 == null && 15 in hashes) problems.add(ChipProblem.KEY_NOT_READ)
        if (data.dg14 != null && !matches(14, data.dg14)) problems.add(ChipProblem.SETTINGS_MISMATCH)
        // The photo is checked like every other file before it is used for anything.
        if (data.photo is PhotoOutcome.Read && !matches(2, data.photo.dg2)) problems.add(ChipProblem.PHOTO_MISMATCH)

        val outcome = data.activeAuth
        if (outcome is ActiveAuthOutcome.Done) {
            val key = data.dg15?.let { DG15File(ByteArrayInputStream(it)).publicKey }
            if (key == null || !ActiveAuthVerifier.verify(key, outcome.challenge, outcome.response)) {
                problems.add(ChipProblem.ANSWER_INVALID)
            }
        }
        return problems
    }
}
