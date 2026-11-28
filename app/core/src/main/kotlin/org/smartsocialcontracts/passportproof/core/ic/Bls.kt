package org.smartsocialcontracts.passportproof.core.ic

import org.bouncycastle.crypto.bls.BLS12_381G1
import org.bouncycastle.crypto.bls.BLS12_381G2
import org.bouncycastle.crypto.bls.BLS12_381Pairing
import org.bouncycastle.crypto.bls.BLS12_381Serialization
import org.bouncycastle.crypto.bls.BLS12_381SubgroupCheck
import org.bouncycastle.crypto.bls.Fp12Element
import org.bouncycastle.crypto.hash2curve.HashToCurveProfile
import org.bouncycastle.crypto.hash2curve.HashToEllipticCurve

/**
 * BLS12-381 signature check as the IC uses it: signatures in G1 (48 bytes), public keys in G2 (96 bytes),
 * ciphersuite BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_. The pairing and hash-to-curve are BouncyCastle's.
 */
object Bls {
    const val SIGNATURE_LENGTH = 48
    const val PUBLIC_KEY_LENGTH = 96

    private const val DOMAIN = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"

    /** Returns false for a bad signature or any malformed input. */
    fun verify(publicKey: ByteArray, signature: ByteArray, message: ByteArray): Boolean {
        if (publicKey.size != PUBLIC_KEY_LENGTH || signature.size != SIGNATURE_LENGTH) return false
        return try {
            val curve = BLS12_381G1.createCurve()
            val sig = BLS12_381Serialization.decompressG1(signature, curve)
            val key = BLS12_381Serialization.decompressG2(publicKey)
            if (sig.isInfinity || key.isInfinity) return false
            if (!BLS12_381SubgroupCheck.isInG1Subgroup(sig) || !BLS12_381SubgroupCheck.isInG2Subgroup(key)) return false
            val hashed = HashToEllipticCurve.getInstance(HashToCurveProfile.BLS12_381_G1_XMD_SHA_256_SSWU_RO, DOMAIN)
                .hashToCurve(message)
            // e(signature, g2) == e(H(message), key)  <=>  e(signature, g2) * e(-H(message), key) == 1
            val product = BLS12_381Pairing.multiPair(
                arrayOf(sig, hashed.negate()),
                arrayOf(BLS12_381G2.getGenerator(), key),
            )
            product == Fp12Element.ONE
        } catch (e: RuntimeException) {
            false
        }
    }
}
