package org.smartsocialcontracts.passportproof.core.chip

import org.jmrtd.AccessKeySpec
import org.jmrtd.PACEKeySpec
import org.jmrtd.PassportService

/**
 * What opens a chip, in the form the chip's own protocols use, so that the details printed in the document need not be
 * kept to open it again (ICAO Doc 9303 part 11).
 *
 * [mrzPassword] is SHA-1 over the document number, the date of birth and the date of expiry, each followed by its check
 * digit: the key K of PACE, 20 bytes. Basic Access Control uses the first 16 of them as K_seed. [can] is the six digits
 * printed on some ID cards, which PACE takes in place of the MRZ. None of it can be turned back into the number and the
 * dates, but it opens the chip for whoever holds it: it is as secret as the dates themselves.
 */
class ChipAccessKey(mrzPassword: ByteArray, val can: String?) {
    val mrzPassword: ByteArray = mrzPassword.copyOf()

    init {
        require(mrzPassword.size == PASSWORD_SIZE) { "The MRZ password has $PASSWORD_SIZE bytes" }
        require(can == null || can.matches(Regex("\\d{6}"))) { "The CAN is six digits" }
    }

    /** PACE with the CAN if there is one, else with the MRZ password. */
    fun paceSpec(): PACEKeySpec =
        if (can != null) PACEKeySpec.createCANKey(can) else PACEKeySpec(mrzPassword, PassportService.MRZ_PACE_KEY_REFERENCE)

    /** BAC with K_seed, the first 16 bytes of the MRZ password. */
    fun bacSpec(): AccessKeySpec = BacSeed(mrzPassword.copyOf(SEED_SIZE))

    override fun equals(other: Any?) = other is ChipAccessKey && mrzPassword.contentEquals(other.mrzPassword) && can == other.can

    override fun hashCode() = 31 * mrzPassword.contentHashCode() + (can?.hashCode() ?: 0)

    /** JMRTD's BAC takes whatever an [AccessKeySpec] gives as K_seed, so the seed can be handed over without the fields. */
    private class BacSeed(private val seed: ByteArray) : AccessKeySpec {
        override fun getAlgorithm() = "BAC"
        override fun getKey(): ByteArray = seed.copyOf()
    }

    companion object {
        const val PASSWORD_SIZE = 20
        private const val SEED_SIZE = 16
    }
}
