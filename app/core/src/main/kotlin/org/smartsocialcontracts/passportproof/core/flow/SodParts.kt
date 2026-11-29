package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.cms.ContentInfo
import org.bouncycastle.asn1.cms.SignedData
import org.bouncycastle.asn1.cms.SignerInfo
import org.bouncycastle.asn1.x509.Certificate
import java.io.IOException
import java.math.BigInteger

class SodException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** The document signer certificate of a SOD, in the pieces the circuits take. */
class DocumentSigner(
    val der: ByteArray,
    /** The certificate's TBSCertificate, the bytes the CSCA signed. */
    val tbs: ByteArray,
    /** The CSCA's signature: for RSA the signature bytes, for ECDSA a DER `SEQUENCE { r, s }`. */
    val signature: ByteArray,
    /** What the CSCA signed it with, for example `rsa` and `sha256`. */
    val signatureKind: String,
    val signatureHash: String,
    val key: SignerKey,
)

/**
 * A SOD (EF.SOD) taken apart: the LDS Security Object (`eContent`), the signed attributes the document signer signed,
 * its signature, and its certificate. Everything is a byte-exact slice of the file in DER, as the circuits hash and
 * check it. Read with BouncyCastle's ASN.1 classes; the signature chain is verified inside the proofs, not here.
 */
class SodParts(
    val eContent: ByteArray,
    /** The DER `SET` of signed attributes, which is what the SOD signature covers. */
    val signedAttributes: ByteArray,
    /** The SOD signature as in the SignerInfo. */
    val rawSignature: ByteArray,
    /** The hash of the signed attributes, for example `sha256`. */
    val digestAlgorithm: String,
    val signer: DocumentSigner,
) {
    /** The SOD signature as the circuits verify it and the private nullifier hashes it (see [circuitSignature]). */
    val signature: ByteArray get() = circuitSignature(rawSignature, signer.key)

    companion object {
        fun parse(sod: ByteArray): SodParts {
            try {
                val contentInfo = ContentInfo.getInstance(ASN1Sequence.getInstance(ASN1InputStream(Der.unwrap(sod, 0x77)).readObject()))
                val signedData = SignedData.getInstance(contentInfo.content)
                val eContent = (signedData.encapContentInfo.content as? ASN1OctetString ?: throw SodException("The SOD has no content")).octets
                val info = SignerInfo.getInstance(signedData.signerInfos.getObjectAt(0))
                val attributes = info.authenticatedAttributes ?: throw SodException("The SOD has no signed attributes")
                val certificate = Certificate.getInstance(signedData.certificates.getObjectAt(0))
                return SodParts(
                    eContent = eContent,
                    signedAttributes = attributes.getEncoded(ASN1Encoding.DER),
                    rawSignature = info.encryptedDigest.octets,
                    digestAlgorithm = hashName(info.digestAlgorithm.algorithm.id),
                    signer = DocumentSigner(
                        der = certificate.getEncoded(ASN1Encoding.DER),
                        tbs = certificate.tbsCertificate.getEncoded(ASN1Encoding.DER),
                        signature = certificate.signature.bytes,
                        signatureKind = signatureKind(certificate.signatureAlgorithm.algorithm.id),
                        signatureHash = signatureHash(certificate.signatureAlgorithm.algorithm.id),
                        key = SignerKey.parse(certificate.subjectPublicKeyInfo),
                    ),
                )
            } catch (e: SodException) {
                throw e
            } catch (e: IOException) {
                throw SodException("The security file could not be read", e)
            } catch (e: RuntimeException) {
                throw SodException("The security file could not be read", e)
            }
        }

        /** Hash algorithms by object identifier. */
        private val hashes = mapOf(
            "1.3.14.3.2.26" to "sha1",
            "2.16.840.1.101.3.4.2.4" to "sha224",
            "2.16.840.1.101.3.4.2.1" to "sha256",
            "2.16.840.1.101.3.4.2.2" to "sha384",
            "2.16.840.1.101.3.4.2.3" to "sha512",
        )

        /** Signature algorithms of certificates: PKCS#1 v1.5 RSA and ECDSA, by object identifier. */
        private val signatures = mapOf(
            "1.2.840.113549.1.1.5" to ("rsa" to "sha1"),
            "1.2.840.113549.1.1.11" to ("rsa" to "sha256"),
            "1.2.840.113549.1.1.12" to ("rsa" to "sha384"),
            "1.2.840.113549.1.1.13" to ("rsa" to "sha512"),
            "1.2.840.10045.4.1" to ("ecdsa" to "sha1"),
            "1.2.840.10045.4.3.1" to ("ecdsa" to "sha224"),
            "1.2.840.10045.4.3.2" to ("ecdsa" to "sha256"),
            "1.2.840.10045.4.3.3" to ("ecdsa" to "sha384"),
            "1.2.840.10045.4.3.4" to ("ecdsa" to "sha512"),
        )

        private fun hashName(oid: String) = hashes[oid] ?: throw SodException("The hash algorithm $oid is not supported")
        private fun signatureKind(oid: String) = signatures[oid]?.first ?: throw SodException("The signature algorithm $oid is not supported (RSA-PSS and others)")
        private fun signatureHash(oid: String) = signatures.getValue(oid).second

        /**
         * A signature as the circuits verify it: an RSA signature in exactly as many bytes as the modulus has; an ECDSA
         * signature as r || s, each as wide as the curve's field, with s reduced to the lower half of the group order
         * (the circuit rejects the other form, so a document has one private nullifier).
         */
        fun circuitSignature(raw: ByteArray, key: SignerKey): ByteArray = when (key) {
            is SignerKey.Rsa -> rsaSignature(raw, key)
            is SignerKey.Ec -> ecdsaSignature(raw, key.order, key.size)
        }

        fun rsaSignature(signature: ByteArray, key: SignerKey.Rsa): ByteArray {
            val stripped = signature.dropWhile { it.toInt() == 0 }.toByteArray()
            if (stripped.size > key.size) throw SodException("The RSA signature is longer than the key")
            return ByteArray(key.size - stripped.size) + stripped
        }

        fun ecdsaSignature(der: ByteArray, order: BigInteger, width: Int): ByteArray {
            val (r, s) = readDerPair(der)
            val low = if (s > order.shiftRight(1)) order.subtract(s) else s
            return SignerKey.fixed(r, width) + SignerKey.fixed(low, width)
        }

        /** `SEQUENCE { INTEGER r, INTEGER s }`, read by hand: the only DER this needs. */
        private fun readDerPair(der: ByteArray): Pair<BigInteger, BigInteger> {
            var i = 0
            fun length(): Int {
                var n = der[i++].toInt() and 0xFF
                if (n and 0x80 != 0) {
                    val count = n and 0x7F
                    if (count !in 1..2) throw SodException("Malformed ECDSA signature")
                    n = 0
                    repeat(count) { n = (n shl 8) or (der[i++].toInt() and 0xFF) }
                }
                return n
            }
            fun integer(): BigInteger {
                if (der[i++].toInt() != 0x02) throw SodException("Malformed ECDSA signature")
                val n = length()
                if (n < 1 || i + n > der.size) throw SodException("Malformed ECDSA signature")
                return BigInteger(der.copyOfRange(i, i + n)).also { i += n }
            }
            try {
                if (der[i++].toInt() != 0x30) throw SodException("Malformed ECDSA signature")
                val end = length() + i
                if (end != der.size) throw SodException("Malformed ECDSA signature")
                val r = integer()
                val s = integer()
                if (i != end || r.signum() <= 0 || s.signum() <= 0) throw SodException("Malformed ECDSA signature")
                return r to s
            } catch (e: IndexOutOfBoundsException) {
                throw SodException("Malformed ECDSA signature", e)
            }
        }
    }
}
