package org.smartsocialcontracts.passportproof.core.protocol

/** What a request asks (protocol section 4): a bit mask and, for the age bit, the minimum age. */
class Query(val mask: Int, val minAge: Int) {
    val nationality get() = mask and NATIONALITY != 0
    val ageAtLeast get() = mask and AGE != 0
    val notExpired get() = mask and NOT_EXPIRED != 0
    val requiresChipAuth get() = mask and CHIP_AUTH != 0

    /** Bits this version of the app does not know. A request that sets one must not be approved (R6). */
    val unknownBits get() = mask and KNOWN_BITS.inv()

    companion object {
        const val NATIONALITY = 1
        const val AGE = 2
        const val NOT_EXPIRED = 4
        const val CHIP_AUTH = 8
        const val KNOWN_BITS = NATIONALITY or AGE or NOT_EXPIRED or CHIP_AUTH
    }
}
