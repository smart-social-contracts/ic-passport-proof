package org.smartsocialcontracts.passportproof.core.flow

import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.DocumentCommitments
import org.smartsocialcontracts.passportproof.core.flow.SignatureAlgorithm.Kind
import java.math.BigInteger

/** The three registration circuits of one document, in proof order. */
class RegistrationCircuits(val dsc: String, val sod: String, val dg: String) {
    val all get() = listOf(dsc, sod, dg)
}

/**
 * Which of the circuits (`circuits/bin`, listed in circuits/README.md) proves a document, from what the document says
 * about its own algorithms. Never a circuit that merely resembles it: a document whose algorithms no circuit covers is
 * refused with a message that names them, before any work is done.
 */
object CircuitSelection {
    const val REQUEST_NOAA = "request_noaa"

    /** CSCA key and padding, then the hash of its signature on the DSC certificate. `_e3` is a CSCA with the exponent 3. */
    val REG_DSC = setOf(
        "reg_dsc_rsa3072_sha256", "reg_dsc_rsa3072_pss_sha256", "reg_dsc_rsa3072_e3_pss_sha256",
        "reg_dsc_rsa4096_sha1", "reg_dsc_rsa4096_sha256", "reg_dsc_rsa4096_pss_sha256", "reg_dsc_rsa4096_e3_sha1", "reg_dsc_rsa4096_e3_pss_sha256",
        "reg_dsc_p256_sha256", "reg_dsc_p384_sha256", "reg_dsc_p384_sha384", "reg_dsc_p521_sha512",
        "reg_dsc_brainpoolp256r1_sha256", "reg_dsc_brainpoolp384r1_sha384", "reg_dsc_brainpoolp512r1_sha512",
    )

    /** The document signer's key and padding, then the hash of its signature on the signed attributes. */
    val REG_SOD = setOf(
        "reg_sod_rsa2048_sha1", "reg_sod_rsa2048_sha256", "reg_sod_rsa2048_pss_sha256",
        "reg_sod_rsa3072_sha256", "reg_sod_rsa3072_pss_sha256", "reg_sod_rsa4096_sha256", "reg_sod_rsa4096_pss_sha256",
        "reg_sod_p256_sha256", "reg_sod_p384_sha384", "reg_sod_p521_sha512",
        "reg_sod_brainpoolp256r1_sha256", "reg_sod_brainpoolp384r1_sha384", "reg_sod_brainpoolp512r1_sha512",
    )

    /** The hash of the data groups, and after `_sa_` the one of the eContent (the SignerInfo's digest algorithm) where it is another. */
    val REG_DG = setOf(
        "reg_dg_sha1", "reg_dg_sha1_sa_sha256", "reg_dg_sha1_sa_sha384", "reg_dg_sha1_sa_sha512",
        "reg_dg_sha256_sa_sha1", "reg_dg_sha256", "reg_dg_sha256_sa_sha384", "reg_dg_sha256_sa_sha512",
        "reg_dg_sha384_sa_sha1", "reg_dg_sha384_sa_sha256", "reg_dg_sha384", "reg_dg_sha384_sa_sha512",
        "reg_dg_sha512_sa_sha1", "reg_dg_sha512_sa_sha256", "reg_dg_sha512_sa_sha384", "reg_dg_sha512",
    )

    val REQUEST = setOf(REQUEST_NOAA, "request_aa_rsa", "request_aa_ecdsa_p256", "request_aa_ecdsa_brainpoolp256r1")

    val ALL = REG_DSC + REG_SOD + REG_DG + REQUEST

    private val HASHES = setOf("sha1", "sha256", "sha384", "sha512")
    private val EXPONENT_3 = BigInteger.valueOf(3)

    /** `request_aa_rsa` takes keys of 1024, 1536 and 2048 bits with these exponents (protocol section 5). */
    private val AA_RSA_BITS = setOf(1024, 1536, 2048)
    private val AA_RSA_EXPONENTS = setOf(BigInteger.valueOf(65537), EXPONENT_3)

    @Throws(SodException::class)
    fun registration(sod: SodParts, csca: CscaMatch, dg15: ByteArray?): RegistrationCircuits {
        requireFits("a document signer certificate", sod.signer.tbs.size, DocumentCommitments.TBS_CERTIFICATE_SIZE)
        requireFits("an eContent", sod.eContent.size, DocumentCommitments.E_CONTENT_SIZE)
        requireFits("signed attributes", sod.signedAttributes.size, DocumentCommitments.SIGNED_ATTRIBUTES_SIZE)
        if (dg15 != null) requireFits("an Active Authentication key file", dg15.size, DocumentCommitments.DG15_SIZE)
        return RegistrationCircuits(dscCircuit(sod, csca), sodCircuit(sod), dgCircuit(sod))
    }

    /** The circuit that answers a request with this document (protocol section 5): one per Active Authentication algorithm. */
    @Throws(SodException::class)
    fun request(chip: ChipData, requiresChipAuth: Boolean): String {
        if (chip.activeAuth !is ActiveAuthOutcome.Done) return REQUEST_NOAA
        return try {
            activeAuthCircuit(chip)
        } catch (e: UnsupportedDocumentException) {
            // A chip whose key has no circuit can still answer a request that does not ask for its signature: aa_skipped
            if (requiresChipAuth) throw e else REQUEST_NOAA
        }
    }

    private fun dscCircuit(sod: SodParts, csca: CscaMatch): String {
        val signature = sod.signer.signatureAlgorithm
        requireHash(signature.hash)
        val exponent3 = csca.rsaExponent == EXPONENT_3
        val (keyId, keyTitle) = when (val key = csca.key) {
            is CscaKey.Rsa -> {
                val bits = "RSA-${key.size * 8}"
                ("rsa${key.size * 8}" + (if (exponent3) "_e3" else "") + (if (signature.kind == Kind.RSA_PSS) "_pss" else "")) to
                    (bits + if (exponent3) " with exponent 3" else "")
            }
            is CscaKey.Ec -> key.curve.id to "ECDSA on ${key.curve.title}"
        }
        return known(REG_DSC, "reg_dsc_${keyId}_${signature.hash}", "${describe(keyTitle, signature)} to sign its document signer certificate")
    }

    private fun sodCircuit(sod: SodParts): String {
        val signature = sod.signatureAlgorithm
        requireHash(signature.hash)
        val (keyId, keyTitle) = when (val key = sod.signer.key) {
            is SignerKey.Rsa -> (key.algorithm + if (signature.kind == Kind.RSA_PSS) "_pss" else "") to "RSA-${key.size * 8}"
            is SignerKey.Ec -> key.algorithm to "ECDSA on ${key.curve.title}"
        }
        if ((sod.signer.key is SignerKey.Ec) != (signature.kind == Kind.ECDSA)) {
            throw UnsupportedDocumentException("$keyTitle as the key of its document signer, with a signature of the other family")
        }
        return known(REG_SOD, "reg_sod_${keyId}_${signature.hash}", "${describe(keyTitle, signature)} to sign its security file")
    }

    /**
     * `reg_dg_*` hashes the data groups with the hash the LDS Security Object names and the eContent with the SignerInfo's
     * digest algorithm. A document often uses one hash for both, and every pair of the four has a circuit.
     */
    private fun dgCircuit(sod: SodParts): String {
        requireHash(sod.dataGroupHash)
        requireHash(sod.digestAlgorithm)
        val id = if (sod.dataGroupHash == sod.digestAlgorithm) "reg_dg_${sod.dataGroupHash}" else "reg_dg_${sod.dataGroupHash}_sa_${sod.digestAlgorithm}"
        return known(REG_DG, id, "${Hashes.title(sod.dataGroupHash)} for its data groups and ${Hashes.title(sod.digestAlgorithm)} for its signed attributes")
    }

    private fun activeAuthCircuit(chip: ChipData): String = when (val key = SignerKey.fromDg15(checkNotNull(chip.dg15))) {
        is SignerKey.Rsa -> {
            if (key.size * 8 !in AA_RSA_BITS || key.exponent !in AA_RSA_EXPONENTS) {
                throw UnsupportedDocumentException("an RSA-${key.size * 8} chip key with the exponent ${key.exponent} for Active Authentication")
            }
            "request_aa_rsa"
        }
        is SignerKey.Ec -> known(REQUEST, "request_aa_ecdsa_${key.algorithm}", "a ${key.curve.title} chip key for Active Authentication").also {
            // The chip's answer must verify with a hash the circuit takes, or the proof would fail: checked here, before proving
            val answer = chip.activeAuth as ActiveAuthOutcome.Done
            ActiveAuthInfo.ecdsaHashSize(key, answer.challenge, answer.response, chip.dg14)
        }
    }

    private fun describe(keyTitle: String, signature: SignatureAlgorithm): String {
        val padding = when (signature.kind) {
            Kind.RSA -> " (PKCS#1 v1.5)"
            Kind.RSA_PSS -> " (PSS)"
            Kind.ECDSA -> ""
        }
        return "$keyTitle$padding with ${Hashes.title(signature.hash)}"
    }

    private fun requireHash(hash: String) {
        if (hash !in HASHES) throw UnsupportedDocumentException("the hash ${Hashes.title(hash)}")
    }

    private fun requireFits(what: String, size: Int, limit: Int) {
        if (size > limit) throw UnsupportedDocumentException("$what of $size bytes (the circuits take at most $limit)")
    }

    private fun known(circuits: Set<String>, id: String, what: String): String {
        if (id !in circuits) throw UnsupportedDocumentException(what)
        return id
    }
}
