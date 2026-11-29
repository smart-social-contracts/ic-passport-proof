package org.smartsocialcontracts.passportproof.core.flow

import org.jmrtd.lds.SODFile
import java.io.ByteArrayInputStream
import java.io.IOException
import java.math.BigInteger
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey

class SodException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** The two parts of the SOD that the private nullifier is computed from, in the form the circuits take them. */
class SodParts(val eContent: ByteArray, val signature: ByteArray) {
    companion object {
        fun parse(sod: ByteArray): SodParts {
            try {
                val file = SODFile(ByteArrayInputStream(sod))
                val key = file.docSigningCertificate.publicKey
                val signature = when (key) {
                    is RSAPublicKey -> rsaSignature(file.encryptedDigest, key)
                    is ECPublicKey -> ecdsaSignature(file.encryptedDigest, key)
                    else -> throw SodException("The document signer's key type is not supported")
                }
                return SodParts(file.eContent, signature)
            } catch (e: IOException) {
                throw SodException("The security file could not be read", e)
            } catch (e: java.security.GeneralSecurityException) {
                throw SodException("The security file could not be read", e)
            } catch (e: RuntimeException) {
                throw SodException("The security file could not be read", e)
            }
        }

        /** An RSA signature as the circuit verifies it: exactly as many bytes as the modulus has. */
        fun rsaSignature(signature: ByteArray, key: RSAPublicKey): ByteArray {
            val length = (key.modulus.bitLength() + 7) / 8
            val stripped = signature.dropWhile { it.toInt() == 0 }.toByteArray()
            if (stripped.size > length) throw SodException("The RSA signature is longer than the key")
            return ByteArray(length - stripped.size) + stripped
        }

        /**
         * An ECDSA signature as the circuit verifies it: r || s, each as wide as the curve's field, with s reduced to
         * the lower half of the group order (the circuit rejects the other one, so a document has one private nullifier).
         */
        fun ecdsaSignature(der: ByteArray, key: ECPublicKey): ByteArray {
            val (r, s) = readDerPair(der)
            val order = key.params.order
            val width = (key.params.curve.field.fieldSize + 7) / 8
            val low = if (s > order.shiftRight(1)) order.subtract(s) else s
            return unsigned(r, width) + unsigned(low, width)
        }

        private fun unsigned(value: BigInteger, width: Int): ByteArray {
            val raw = value.toByteArray().dropWhile { it.toInt() == 0 }.toByteArray()
            if (raw.size > width) throw SodException("An ECDSA signature value is wider than the curve")
            return ByteArray(width - raw.size) + raw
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
