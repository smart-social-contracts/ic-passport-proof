package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set

/**
 * The hash a chip with an ECDSA Active Authentication key signed its answer with (ICAO Doc 9303 part 11, 6.1.2.3).
 * DG14 names it too (9.2.4, one of the ecdsa-plain-SHA identifiers of BSI TR-03111), but only the hash the chip really
 * used verifies, so the answer is checked under both hashes a circuit takes and DG14 is read only to say why neither
 * does. An RSA key needs neither: the hash is in the trailer of its signature.
 */
object ActiveAuthInfo {
    private const val ACTIVE_AUTHENTICATION = "2.23.136.1.1.5"

    private val ecdsaPlain = mapOf(
        "0.4.0.127.0.7.1.1.4.1.1" to "sha1",
        "0.4.0.127.0.7.1.1.4.1.2" to "sha224",
        "0.4.0.127.0.7.1.1.4.1.3" to "sha256",
        "0.4.0.127.0.7.1.1.4.1.4" to "sha384",
        "0.4.0.127.0.7.1.1.4.1.5" to "sha512",
    )

    /**
     * Bytes of the hash [response] was signed with: 20 (SHA-1) or 32 (SHA-256), whichever verifies as a plain r || s signature
     * of [challenge] under the chip's [key]. Nothing is trusted from DG14. If neither does the answer is of no use to a
     * circuit, and the refusal says what DG14 shows: a hash no circuit takes, or an answer that does not verify.
     */
    @Throws(SodException::class)
    fun ecdsaHashSize(key: SignerKey.Ec, challenge: ByteArray, response: ByteArray, dg14: ByteArray?): Int {
        for (hash in listOf("sha256", "sha1")) {
            if (SignatureCheck.verifiesPlainEcdsa(key, Hashes.hash(hash, challenge), response)) return Hashes.digest(hash).digestSize
        }
        if (dg14 != null) hashSize(dg14)
        throw UnsupportedDocumentException("an Active Authentication answer that verifies with neither SHA-1 nor SHA-256")
    }

    /** Bytes of the hash DG14 says an ECDSA chip key signs with, if it is one the circuits take: 20 (SHA-1) or 32 (SHA-256). */
    @Throws(SodException::class)
    fun hashSize(dg14: ByteArray?): Int {
        val hash = hash(dg14)
        return when (hash) {
            "sha1" -> 20
            "sha256" -> 32
            else -> throw UnsupportedDocumentException("a chip that signs Active Authentication with ${Hashes.title(hash)}")
        }
    }

    private fun hash(dg14: ByteArray?): String {
        if (dg14 == null) throw UnsupportedDocumentException("an ECDSA Active Authentication key without a DG14 that names its hash")
        val infos = try {
            ASN1Set.getInstance(Der.unwrap(dg14, 0x6E))
        } catch (e: IllegalArgumentException) {
            throw SodException("The chip's DG14 could not be read", e)
        }
        for (info in infos) {
            val parts = ASN1Sequence.getInstance(info)
            if (parts.size() == 3 && (parts.getObjectAt(0) as? ASN1ObjectIdentifier)?.id == ACTIVE_AUTHENTICATION) {
                val oid = (parts.getObjectAt(2) as? ASN1ObjectIdentifier)?.id
                return ecdsaPlain[oid] ?: throw UnsupportedDocumentException("a chip that signs Active Authentication with the algorithm $oid")
            }
        }
        throw UnsupportedDocumentException("an ECDSA Active Authentication key whose DG14 does not name its hash")
    }
}
