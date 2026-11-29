package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.crypto.digests.SHA1Digest
import org.bouncycastle.crypto.digests.SHA224Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.StandardDSAEncoding
import java.math.BigInteger
import java.security.MessageDigest

/**
 * Checks which CSCA signed a document signer certificate, so that registration opens the right leaf of the trust-anchor
 * tree. The registry lists CSCA keys without their certificates, so the phone tries them: PKCS#1 v1.5 RSA and ECDSA
 * only, which is what the registration circuits verify. This is a selection aid; the proof itself checks the signature.
 */
object SignatureCheck {
    /** True if [signature] by the key [csca] is a valid signature of [signed], which was hashed with [hash]. */
    fun verifiesBy(csca: CscaKey, signed: ByteArray, signature: ByteArray, kind: String, hash: String): Boolean = try {
        when {
            kind == "rsa" && csca is CscaKey.Rsa -> rsaExponent(csca, signed, signature, hash) != null
            kind == "ecdsa" && csca is CscaKey.Ec -> ecdsa(csca, signed, signature, hash)
            else -> false
        }
    } catch (e: RuntimeException) {
        false
    }

    /** The public exponent under which the RSA signature verifies, or null: the registry lists only the modulus. */
    fun rsaExponent(csca: CscaKey.Rsa, signed: ByteArray, signature: ByteArray, hash: String): BigInteger? =
        csca.exponents.firstOrNull { rsa(csca.modulus, it, signed, signature, hash) }

    private val digestInfoPrefixes = mapOf(
        "sha1" to "3021300906052b0e03021a05000414",
        "sha224" to "302d300d06096086480165030402040500041c",
        "sha256" to "3031300d060960864801650304020105000420",
        "sha384" to "3041300d060960864801650304020205000430",
        "sha512" to "3051300d060960864801650304020305000440",
    )

    private fun javaName(hash: String) = mapOf("sha1" to "SHA-1", "sha224" to "SHA-224", "sha256" to "SHA-256", "sha384" to "SHA-384", "sha512" to "SHA-512").getValue(hash)

    private fun rsa(modulus: BigInteger, exponent: BigInteger, signed: ByteArray, signature: ByteArray, hash: String): Boolean {
        val size = (modulus.bitLength() + 7) / 8
        val s = BigInteger(1, signature)
        if (s >= modulus) return false
        val opened = SignerKey.fixed(s.modPow(exponent, modulus), size)
        val digestInfo = hex(digestInfoPrefixes.getValue(hash)) + MessageDigest.getInstance(javaName(hash)).digest(signed)
        val expected = byteArrayOf(0, 1) + ByteArray(size - digestInfo.size - 3) { 0xFF.toByte() } + byteArrayOf(0) + digestInfo
        return opened.contentEquals(expected)
    }

    private fun ecdsa(key: CscaKey.Ec, signed: ByteArray, signature: ByteArray, hash: String): Boolean {
        val parameters = ECNamedCurveTable.getByName(key.curve) ?: return false
        val domain = ECDomainParameters(parameters)
        val point = domain.curve.decodePoint(byteArrayOf(4) + key.x + key.y)
        val (r, s) = StandardDSAEncoding.INSTANCE.decode(domain.n, signature)
        val digest = when (hash) {
            "sha1" -> SHA1Digest()
            "sha224" -> SHA224Digest()
            "sha256" -> SHA256Digest()
            "sha384" -> SHA384Digest()
            "sha512" -> SHA512Digest()
            else -> return false
        }
        return ECDSASigner().run {
            init(false, ECPublicKeyParameters(point, domain))
            verifySignature(digest(digest, signed), r, s)
        }
    }

    private fun digest(digest: Digest, data: ByteArray): ByteArray {
        digest.update(data, 0, data.size)
        return ByteArray(digest.digestSize).also { digest.doFinal(it, 0) }
    }

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}

/** A CSCA key as the registry lists it: the RSA modulus, or X || Y of a point. The exponent is not listed. */
sealed class CscaKey {
    class Rsa(val modulus: BigInteger) : CscaKey() {
        /** The exponents tried, in order. 65537 is nearly universal; 3 appears on old documents. */
        val exponents = listOf(BigInteger.valueOf(65537), BigInteger.valueOf(3))
    }

    class Ec(val curve: String, val x: ByteArray, val y: ByteArray) : CscaKey()

    companion object {
        /**
         * Reads the registry's `public_key` of an entry. EC keys are assigned a curve from their size; only the curves of
         * circuits that exist are tried.
         */
        fun of(publicKey: ByteArray): CscaKey? = when (publicKey.size) {
            256, 384, 512 -> Rsa(BigInteger(1, publicKey))
            64 -> Ec("secp256r1", publicKey.copyOfRange(0, 32), publicKey.copyOfRange(32, 64))
            96 -> Ec("secp384r1", publicKey.copyOfRange(0, 48), publicKey.copyOfRange(48, 96))
            else -> null
        }
    }
}
