package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.digests.SHA1Digest
import org.bouncycastle.crypto.digests.SHA224Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA512Digest

/** The document uses something that no circuit covers. The message says what, in words for the user. */
class UnsupportedDocumentException(what: String) : SodException("This document uses $what, which this version of the app cannot prove yet.")

/** The hash algorithms of documents, by the short names circuit ids use: `sha1`, `sha256`. SHA-224 is read, so that it can be named, but has no circuit. */
object Hashes {
    private val names = mapOf(
        "1.3.14.3.2.26" to "sha1",
        "2.16.840.1.101.3.4.2.4" to "sha224",
        "2.16.840.1.101.3.4.2.1" to "sha256",
        "2.16.840.1.101.3.4.2.2" to "sha384",
        "2.16.840.1.101.3.4.2.3" to "sha512",
    )

    fun name(oid: String): String = names[oid] ?: throw UnsupportedDocumentException("the hash algorithm $oid")

    /** For the user, and the name Java and the ICAO documents give it: `SHA-256`. */
    fun title(name: String) = "SHA-" + name.removePrefix("sha")

    fun digest(name: String): Digest = when (name) {
        "sha1" -> SHA1Digest()
        "sha224" -> SHA224Digest()
        "sha256" -> SHA256Digest()
        "sha384" -> SHA384Digest()
        "sha512" -> SHA512Digest()
        else -> throw IllegalArgumentException("Unknown hash $name")
    }

    fun hash(name: String, data: ByteArray): ByteArray {
        val digest = digest(name)
        digest.update(data, 0, data.size)
        return ByteArray(digest.digestSize).also { digest.doFinal(it, 0) }
    }
}

/** How a certificate or a SOD was signed, as the document names it. [saltLength] is the salt of a PSS signature and 0 otherwise. */
class SignatureAlgorithm(val kind: Kind, val hash: String, val saltLength: Int = 0) {
    enum class Kind { RSA, RSA_PSS, ECDSA }

    companion object {
        /** The longest PSS salt a circuit takes. */
        const val MAX_PSS_SALT = 64

        private const val RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
        private const val RSASSA_PSS = "1.2.840.113549.1.1.10"
        private const val MGF1 = "1.2.840.113549.1.1.8"

        /** The algorithms that name their hash: PKCS#1 v1.5 RSA and ECDSA. */
        private val named = mapOf(
            "1.2.840.113549.1.1.5" to (Kind.RSA to "sha1"),
            "1.2.840.113549.1.1.14" to (Kind.RSA to "sha224"),
            "1.2.840.113549.1.1.11" to (Kind.RSA to "sha256"),
            "1.2.840.113549.1.1.12" to (Kind.RSA to "sha384"),
            "1.2.840.113549.1.1.13" to (Kind.RSA to "sha512"),
            "1.2.840.10045.4.1" to (Kind.ECDSA to "sha1"),
            "1.2.840.10045.4.3.1" to (Kind.ECDSA to "sha224"),
            "1.2.840.10045.4.3.2" to (Kind.ECDSA to "sha256"),
            "1.2.840.10045.4.3.3" to (Kind.ECDSA to "sha384"),
            "1.2.840.10045.4.3.4" to (Kind.ECDSA to "sha512"),
        )

        /**
         * The algorithm of an AlgorithmIdentifier. A SignerInfo may say only `rsaEncryption` and leave the hash to its digest
         * algorithm, [digestAlgorithm]; a certificate always names it.
         */
        fun of(identifier: AlgorithmIdentifier, digestAlgorithm: String? = null): SignatureAlgorithm {
            val oid = identifier.algorithm.id
            named[oid]?.let { (kind, hash) -> return SignatureAlgorithm(kind, hash) }
            return when (oid) {
                RSA_ENCRYPTION -> SignatureAlgorithm(Kind.RSA, digestAlgorithm ?: throw UnsupportedDocumentException("an RSA signature that names no hash"))
                RSASSA_PSS -> pss(identifier)
                else -> throw UnsupportedDocumentException("the signature algorithm $oid")
            }
        }

        private fun pss(identifier: AlgorithmIdentifier): SignatureAlgorithm {
            // Without parameters RSASSA-PSS means SHA-1, MGF1 with SHA-1 and a salt of 20 bytes: what an empty sequence parses to
            val parameters = RSASSAPSSparams.getInstance(identifier.parameters ?: DERSequence())
            val hash = Hashes.name(parameters.hashAlgorithm.algorithm.id)
            val mask = parameters.maskGenAlgorithm
            if (mask.algorithm.id != MGF1 || Hashes.name(AlgorithmIdentifier.getInstance(mask.parameters).algorithm.id) != hash) {
                throw UnsupportedDocumentException("an RSA-PSS signature whose mask function uses another hash than ${Hashes.title(hash)}")
            }
            if (parameters.trailerField.intValueExact() != 1) throw UnsupportedDocumentException("an RSA-PSS signature with an unusual trailer")
            val salt = parameters.saltLength.intValueExact()
            if (salt !in 0..MAX_PSS_SALT) throw UnsupportedDocumentException("an RSA-PSS signature with a salt of $salt bytes")
            return SignatureAlgorithm(Kind.RSA_PSS, hash, salt)
        }
    }
}
