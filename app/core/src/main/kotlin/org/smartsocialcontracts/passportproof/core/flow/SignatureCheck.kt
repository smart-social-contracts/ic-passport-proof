package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.crypto.engines.RSAEngine
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.PSSSigner
import org.bouncycastle.crypto.signers.StandardDSAEncoding
import org.smartsocialcontracts.passportproof.core.protocol.CscaEntry
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import java.io.IOException
import java.math.BigInteger

/** No trust anchor of the registry signed this document's certificate. The screen has its own sentence for this, in every language. */
class UnknownAuthorityException : ProverException("The registry does not list the certificate authority of this document, so it cannot be registered yet.")

/** The registry's entry whose key signed a document signer certificate, and what the circuit of that key must be told about it. */
class CscaMatch(
    val entry: CscaEntry,
    val key: CscaKey,
    /** The public exponent under which an RSA key verified the signature: the registry lists only the modulus. Null for an EC key. */
    val rsaExponent: BigInteger?,
)

/** A CSCA key as the registry lists it: the RSA modulus, or X || Y of a point. The exponent and the curve are not listed. */
sealed class CscaKey {
    /** [size] is the length of the modulus in bytes as the registry lists it, which is the width of the circuit's input. */
    class Rsa(val modulus: BigInteger, val size: Int) : CscaKey()

    class Ec(val curve: Curve, val x: ByteArray, val y: ByteArray) : CscaKey()

    companion object {
        /** The shortest RSA modulus a registry lists: 1024 bits. Shorter entries are points. */
        private const val MIN_RSA_SIZE = 128

        /**
         * What [publicKey] may be for a certificate signed with [kind]. An RSA key is read as it is. A point may be on any
         * curve with coordinates of its width (P-256 and brainpoolP256r1 have the same size): the signature decides.
         */
        fun candidates(publicKey: ByteArray, kind: SignatureAlgorithm.Kind): List<CscaKey> = when {
            kind != SignatureAlgorithm.Kind.ECDSA -> if (publicKey.size >= MIN_RSA_SIZE) listOf(Rsa(BigInteger(1, publicKey), publicKey.size)) else emptyList()
            publicKey.size % 2 != 0 -> emptyList()
            else -> {
                val half = publicKey.size / 2
                Curves.withCoordinateSize(half).map { Ec(it, publicKey.copyOfRange(0, half), publicKey.copyOfRange(half, publicKey.size)) }
            }
        }
    }
}

/**
 * Finds which CSCA signed a document signer certificate, so that registration opens the right leaf of the trust-anchor
 * tree and knows the curve or the exponent that its circuit is named after. The registry lists CSCA keys without their
 * certificates, so the phone tries them. This is a selection aid; the proof itself checks the signature.
 */
object SignatureCheck {
    /** The exponents tried for an RSA CSCA, in order: 65537 is nearly universal, 3 is China, Korea and the Holy See. */
    private val exponents = listOf(BigInteger.valueOf(65537), BigInteger.valueOf(3))

    private val digestInfoPrefixes = mapOf(
        "sha1" to "3021300906052b0e03021a05000414",
        "sha224" to "302d300d06096086480165030402040500041c",
        "sha256" to "3031300d060960864801650304020105000420",
        "sha384" to "3041300d060960864801650304020205000430",
        "sha512" to "3051300d060960864801650304020305000440",
    )

    @Throws(ProverException::class)
    fun findCsca(entries: List<CscaEntry>, dsc: DocumentSigner): CscaMatch {
        entries.forEachIndexed { i, e -> if (e.index != i.toLong()) throw ProverException("The registry's trust anchors are not in order") }
        for (entry in entries) {
            for (key in CscaKey.candidates(entry.publicKey, dsc.signatureAlgorithm.kind)) {
                when (key) {
                    is CscaKey.Rsa -> exponents.firstOrNull { verifiesRsa(key, it, dsc) }?.let { return CscaMatch(entry, key, it) }
                    is CscaKey.Ec -> if (verifiesEcdsa(key, dsc)) return CscaMatch(entry, key, null)
                }
            }
        }
        throw UnknownAuthorityException()
    }

    private fun verifiesRsa(key: CscaKey.Rsa, exponent: BigInteger, dsc: DocumentSigner): Boolean = attempt {
        val algorithm = dsc.signatureAlgorithm
        if (algorithm.kind == SignatureAlgorithm.Kind.RSA_PSS) pss(key, exponent, dsc) else pkcs1(key, exponent, dsc)
    }

    private fun pkcs1(key: CscaKey.Rsa, exponent: BigInteger, dsc: DocumentSigner): Boolean {
        val hash = dsc.signatureAlgorithm.hash
        val s = BigInteger(1, dsc.signature)
        if (s >= key.modulus) return false
        val opened = SignerKey.fixed(s.modPow(exponent, key.modulus), key.size)
        val digestInfo = hex(digestInfoPrefixes.getValue(hash)) + Hashes.hash(hash, dsc.tbs)
        val expected = byteArrayOf(0, 1) + ByteArray(key.size - digestInfo.size - 3) { 0xFF.toByte() } + byteArrayOf(0) + digestInfo
        return opened.contentEquals(expected)
    }

    private fun pss(key: CscaKey.Rsa, exponent: BigInteger, dsc: DocumentSigner): Boolean {
        val algorithm = dsc.signatureAlgorithm
        val signer = PSSSigner(RSAEngine(), Hashes.digest(algorithm.hash), Hashes.digest(algorithm.hash), algorithm.saltLength)
        signer.init(false, RSAKeyParameters(false, key.modulus, exponent))
        signer.update(dsc.tbs, 0, dsc.tbs.size)
        return signer.verifySignature(dsc.signature)
    }

    private fun verifiesEcdsa(key: CscaKey.Ec, dsc: DocumentSigner): Boolean = attempt {
        val domain = ECDomainParameters(key.curve.parameters)
        val (r, s) = StandardDSAEncoding.INSTANCE.decode(domain.n, dsc.signature)
        ecdsaVerifier(domain, key.x, key.y).verifySignature(Hashes.hash(dsc.signatureAlgorithm.hash, dsc.tbs), r, s)
    }

    /** True if [response], a plain r || s, is a signature of [digest] under the chip's [key]. */
    fun verifiesPlainEcdsa(key: SignerKey.Ec, digest: ByteArray, response: ByteArray): Boolean = attempt {
        if (response.size != 2 * key.size) return@attempt false
        val domain = ECDomainParameters(key.curve.parameters)
        val r = BigInteger(1, response.copyOfRange(0, key.size))
        val s = BigInteger(1, response.copyOfRange(key.size, response.size))
        ecdsaVerifier(domain, key.x, key.y).verifySignature(digest, r, s)
    }

    private fun ecdsaVerifier(domain: ECDomainParameters, x: ByteArray, y: ByteArray) = ECDSASigner().apply {
        // A point that is not on this curve is refused here: the same bytes may be on the curve of the same size
        init(false, ECPublicKeyParameters(domain.curve.decodePoint(byteArrayOf(4) + x + y), domain))
    }

    /** A signature that is malformed, or a key that does not fit, is not a match. */
    private fun attempt(check: () -> Boolean): Boolean = try {
        check()
    } catch (e: RuntimeException) {
        false
    } catch (e: IOException) {
        false
    }

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
