package org.smartsocialcontracts.passportproof.core.photo

import org.smartsocialcontracts.passportproof.core.chip.ChipChecks
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.chip.PhotoOutcome

/**
 * The one place where the photo a chip gave becomes the small picture My documents keeps, and so the one place that hands
 * a DG2 file to a picture decoder (R9): only a file that hashes to what the SOD lists for DG2 goes to [maker]. A DG2 that
 * does not, or none, gives null and no decoder is started. Decoding takes a while on a slow phone: call this off the
 * main thread.
 */
class FacePhotos(private val maker: PhotoMaker) {
    /** The small picture of the photo [chip] holds, or null: no photo, one that does not match the SOD, or one that cannot be decoded. */
    fun thumbnail(chip: ChipData): ByteArray? {
        val photo = chip.photo as? PhotoOutcome.Read ?: return null
        if (!ChipChecks.photoMatchesSod(chip)) return null
        return maker.thumbnail(photo.dg2)
    }
}
