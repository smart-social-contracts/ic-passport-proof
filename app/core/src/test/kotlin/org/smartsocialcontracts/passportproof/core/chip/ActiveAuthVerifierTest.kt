package org.smartsocialcontracts.passportproof.core.chip

import org.bouncycastle.crypto.digests.SHA1Digest
import org.bouncycastle.crypto.digests.SHA224Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.engines.RSAEngine
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters
import org.bouncycastle.crypto.signers.ISO9796d2Signer
import org.bouncycastle.crypto.Digest
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPublicKey
import java.security.SecureRandom

/**
 * RSA Active Authentication against BouncyCastle's ISO 9796-2 signer, an implementation of the standard that is
 * independent of the verifier under test, with every hash the trailer can name (ICAO Doc 9303 part 11, 6.1.2.2).
 */
class ActiveAuthVerifierTest {
    private val challenge = byteArrayOf(8, 7, 6, 5, 4, 3, 2, 1)
    private val random = SecureRandom()

    private fun chipAnswer(key: RSAPrivateCrtKey, digest: Digest, implicitTrailer: Boolean, trailerLength: Int): ByteArray {
        val signer = ISO9796d2Signer(RSAEngine(), digest, implicitTrailer)
        signer.init(true, RSAPrivateCrtKeyParameters(key.modulus, key.publicExponent, key.privateExponent, key.primeP, key.primeQ, key.primeExponentP, key.primeExponentQ, key.crtCoefficient))
        // The chip's own random M1 fills the block; the terminal's challenge is M2, which is not recovered.
        val m1 = ByteArray(key.modulus.bitLength() / 8 - digest.digestSize - 1 - trailerLength).also(random::nextBytes)
        (m1 + challenge).let { signer.update(it, 0, it.size) }
        return signer.generateSignature()
    }

    @Test
    fun acceptsEveryHashTheTrailerCanName() {
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(1536) }.generateKeyPair()
        val private = pair.private as RSAPrivateCrtKey
        val public = pair.public as RSAPublicKey
        val cases = listOf<Triple<Digest, Boolean, Int>>(
            Triple(SHA1Digest(), true, 1), // trailer 0xBC
            Triple(SHA1Digest(), false, 2), // trailer 0x33CC
            Triple(SHA224Digest(), false, 2),
            Triple(SHA256Digest(), false, 2),
            Triple(SHA384Digest(), false, 2),
            Triple(SHA512Digest(), false, 2),
        )
        for ((digest, implicit, trailer) in cases) {
            val answer = chipAnswer(private, digest, implicit, trailer)
            assertTrue(digest.algorithmName, ActiveAuthVerifier.verify(public, challenge, answer))
            assertFalse(ActiveAuthVerifier.verify(public, byteArrayOf(0, 0, 0, 0, 0, 0, 0, 1), answer))
            assertFalse(ActiveAuthVerifier.verify(public, challenge, answer.copyOf().also { it[7] = (it[7].toInt() xor 0x10).toByte() }))
        }
    }
}
