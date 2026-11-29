package org.smartsocialcontracts.passportproof.core.progress

/**
 * The size of every circuit in gates, as `bb gates` reports them (circuits/BENCHMARKS.md, 29 Nov 2026). The time a proof
 * takes grows with it, so it is what the first guess of a step's duration is made from. The numbers need not be exact:
 * a circuit that changed a little still gets a fair guess, and the phone's own measurements correct the rest.
 * `ProvingSpeedTest` fails when a circuit of `CircuitSelection` is missing here.
 */
object CircuitGates {
    val GATES: Map<String, Int> = mapOf(
        "reg_dg_sha1" to 293_516, "reg_dg_sha1_sa_sha256" to 219_510, "reg_dg_sha1_sa_sha384" to 347_336, "reg_dg_sha1_sa_sha512" to 347_524,
        "reg_dg_sha256" to 136_181, "reg_dg_sha256_sa_sha1" to 221_940, "reg_dg_sha256_sa_sha384" to 265_668, "reg_dg_sha256_sa_sha512" to 265_856,
        "reg_dg_sha384" to 399_106, "reg_dg_sha384_sa_sha1" to 364_892, "reg_dg_sha384_sa_sha256" to 281_249, "reg_dg_sha384_sa_sha512" to 399_294,
        "reg_dg_sha512" to 399_482, "reg_dg_sha512_sa_sha1" to 365_080, "reg_dg_sha512_sa_sha256" to 281_437, "reg_dg_sha512_sa_sha384" to 399_294,
        "reg_dsc_brainpoolp256r1_sha256" to 192_896, "reg_dsc_brainpoolp384r1_sha384" to 514_429, "reg_dsc_brainpoolp512r1_sha512" to 675_471,
        "reg_dsc_p256_sha256" to 192_896, "reg_dsc_p384_sha256" to 304_600, "reg_dsc_p384_sha384" to 514_429, "reg_dsc_p521_sha512" to 685_203,
        "reg_dsc_rsa3072_e3_pss_sha256" to 197_937, "reg_dsc_rsa3072_pss_sha256" to 197_937, "reg_dsc_rsa3072_sha256" to 134_905,
        "reg_dsc_rsa4096_e3_pss_sha256" to 236_199, "reg_dsc_rsa4096_e3_sha1" to 281_722, "reg_dsc_rsa4096_pss_sha256" to 236_199,
        "reg_dsc_rsa4096_sha1" to 281_722, "reg_dsc_rsa4096_sha256" to 155_247,
        "reg_sod_brainpoolp256r1_sha256" to 191_254, "reg_sod_brainpoolp384r1_sha384" to 371_529, "reg_sod_brainpoolp512r1_sha512" to 532_628,
        "reg_sod_p256_sha256" to 191_254, "reg_sod_p384_sha384" to 371_529, "reg_sod_p521_sha512" to 542_200,
        "reg_sod_rsa2048_pss_sha256" to 200_400, "reg_sod_rsa2048_sha1" to 192_584, "reg_sod_rsa2048_sha256" to 155_232,
        "reg_sod_rsa3072_pss_sha256" to 256_978, "reg_sod_rsa3072_sha256" to 194_018, "reg_sod_rsa4096_pss_sha256" to 328_906, "reg_sod_rsa4096_sha256" to 248_155,
        "request_aa_ecdsa_brainpoolp256r1" to 129_405, "request_aa_ecdsa_p256" to 129_405, "request_aa_rsa" to 116_777, "request_noaa" to 6_338,
    )
}

/**
 * How fast this phone proves: milliseconds per thousand gates. It starts as a guess and is corrected by every proof the
 * phone makes. The app keeps this one number between runs and nothing else: not which circuits were proven, which would
 * say what kind of document was read.
 */
class ProvingSpeed(val millisPerThousandGates: Double = FIRST_GUESS) {
    /** How long proving [circuitId] may take, or null for a circuit whose size is not known. */
    fun estimateMillis(circuitId: String): Long? = CircuitGates.GATES[circuitId]?.let { (it / 1000.0 * millisPerThousandGates).toLong() }

    /** The speed after a proof of [circuitId] took [millis]: halfway between what was believed and what was just measured. */
    fun after(circuitId: String, millis: Long): ProvingSpeed {
        val gates = CircuitGates.GATES[circuitId] ?: return this
        return ProvingSpeed((millisPerThousandGates + millis / (gates / 1000.0)) / 2)
    }

    companion object {
        /**
         * About four times what the laptop of circuits/BENCHMARKS.md needs with four threads (18 ms per thousand gates): a
         * mid-range phone. Only a starting point; the first proof replaces half of it.
         */
        const val FIRST_GUESS = 70.0
    }
}
