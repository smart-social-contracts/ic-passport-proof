package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set

/**
 * What DG14 says about Active Authentication (ICAO Doc 9303 part 11, 9.2.4): a chip with an ECDSA key names the hash it
 * signs the challenge with, as one of the ecdsa-plain-SHA identifiers of BSI TR-03111. An RSA key needs no DG14: the
 * hash is in the trailer of its signature.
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

    /** Bytes of the hash an ECDSA chip key signs with, which the circuits take as 20 (SHA-1) or 32 (SHA-256). */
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
