package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X9ECParameters
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import java.math.BigInteger

/**
 * The public key of a signer, as the circuits take it: an RSA modulus and exponent, or the point of an elliptic curve
 * as two coordinates. Read from a SubjectPublicKeyInfo with BouncyCastle's ASN.1 classes only, so that curves the
 * phone's own crypto library lacks (the Brainpool curves) can still be read. The curve may be named or spelled out.
 */
sealed class SignerKey {
    /** The part of a circuit id that names this key: `rsa2048`, `p256`. */
    abstract val algorithm: String

    class Rsa(val modulus: BigInteger, val exponent: BigInteger) : SignerKey() {
        /** Bytes in the modulus: the width of its signatures and of the key as the circuits hold it. */
        val size get() = (modulus.bitLength() + 7) / 8
        override val algorithm get() = "rsa${size * 8}"
        fun modulusBytes() = fixed(modulus, size)
    }

    class Ec(val curve: Curve, val x: ByteArray, val y: ByteArray) : SignerKey() {
        override val algorithm get() = curve.id
        val order: BigInteger get() = curve.order

        /** Bytes in a coordinate. */
        val size get() = x.size
    }

    companion object {
        private const val RSA_ENCRYPTION = "1.2.840.113549.1.1.1"

        /** A key restricted to RSASSA-PSS names that instead; the key itself is the same. */
        private const val RSASSA_PSS = "1.2.840.113549.1.1.10"

        fun parse(spki: SubjectPublicKeyInfo): SignerKey {
            val algorithm = spki.algorithm.algorithm
            return when {
                algorithm == X9ObjectIdentifiers.id_ecPublicKey -> {
                    val curve = curveOf(spki.algorithm.parameters)
                    val point = spki.publicKeyData.bytes
                    if (point.size != 1 + 2 * curve.size || point[0].toInt() != 4) throw SodException("The key's point is not an uncompressed point of ${curve.title}")
                    Ec(curve, point.copyOfRange(1, 1 + curve.size), point.copyOfRange(1 + curve.size, point.size))
                }
                algorithm.id == RSA_ENCRYPTION || algorithm.id == RSASSA_PSS -> RSAPublicKey.getInstance(spki.parsePublicKey()).let { Rsa(it.modulus, it.publicExponent) }
                else -> throw UnsupportedDocumentException("a key of the type ${algorithm.id}")
            }
        }

        /** The curve a key's parameters name or spell out, as most CSCAs do. */
        private fun curveOf(parameters: ASN1Encodable?): Curve = when (val curve = parameters?.toASN1Primitive()) {
            is ASN1ObjectIdentifier -> Curves.byOid(curve.id)
                ?: throw UnsupportedDocumentException("the curve ${ECNamedCurveTable.getName(curve) ?: curve.id}")
            is ASN1Sequence -> Curves.spelledOutAs(X9ECParameters.getInstance(curve))
                ?: throw UnsupportedDocumentException("an elliptic curve that is none of the six with a circuit")
            else -> throw SodException("The key does not say which curve it is on")
        }

        /** A key from a DER SubjectPublicKeyInfo. */
        fun parse(spkiDer: ByteArray): SignerKey = try {
            parse(SubjectPublicKeyInfo.getInstance(ASN1InputStream(spkiDer).readObject()))
        } catch (e: java.io.IOException) {
            throw SodException("The key could not be read", e)
        } catch (e: IllegalArgumentException) {
            throw SodException("The key could not be read", e)
        }

        /** The key in a DG15 file: the file is tag 0x6F around a SubjectPublicKeyInfo. */
        fun fromDg15(dg15: ByteArray): SignerKey = parse(Der.unwrap(dg15, 0x6F))

        fun fixed(value: BigInteger, size: Int): ByteArray {
            val raw = value.toByteArray().dropWhile { it.toInt() == 0 }.toByteArray()
            if (raw.size > size) throw SodException("A value is wider than its field")
            return ByteArray(size - raw.size) + raw
        }
    }
}

/** The little DER that is needed outside BouncyCastle's object model. */
object Der {
    /** The content of the TLV that starts with [tag], without its header. */
    fun unwrap(data: ByteArray, tag: Int): ByteArray {
        if (data.size < 2 || (data[0].toInt() and 0xFF) != tag) throw SodException("Expected a file tagged 0x${tag.toString(16)}")
        var length = data[1].toInt() and 0xFF
        var offset = 2
        if (length and 0x80 != 0) {
            val count = length and 0x7F
            if (count !in 1..3 || data.size < 2 + count) throw SodException("Bad length in a file header")
            length = 0
            repeat(count) { length = (length shl 8) or (data[offset++].toInt() and 0xFF) }
        }
        if (offset + length > data.size) throw SodException("A file is shorter than its header says")
        return data.copyOfRange(offset, offset + length)
    }
}
