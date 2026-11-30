package org.smartsocialcontracts.passportproof.core.photo

/**
 * Makes the small picture that My documents keeps from the EF.DG2 file the chip gave: finds the face image in it, decodes
 * it in memory, scales it to [Thumbnail]'s size and encodes it as a JPEG with nothing else in it. The Android side
 * decodes (the framework for JPEG, OpenJPEG for JPEG 2000); the core only decides what is kept.
 */
fun interface PhotoMaker {
    /** Null if DG2 holds no picture, or one that cannot be decoded. */
    fun thumbnail(dg2: ByteArray): ByteArray?
}
