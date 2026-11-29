package org.smartsocialcontracts.passportproof.core.chip

import org.jmrtd.Util
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class ActiveAuthEcdsaTest {
    private val challenge = byteArrayOf(8, 7, 6, 5, 4, 3, 2, 1)

    private fun check(curve: String, hash: String) {
        val provider = Util.getBouncyCastleProvider()
        val pair = KeyPairGenerator.getInstance("EC", provider).apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()
        val answer = Signature.getInstance("${hash}withPLAIN-ECDSA", provider).run {
            initSign(pair.private)
            update(challenge)
            sign()
        }
        assertTrue("$curve $hash", ActiveAuthVerifier.verify(pair.public, challenge, answer))
        assertFalse(ActiveAuthVerifier.verify(pair.public, byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0), answer))
        assertFalse(ActiveAuthVerifier.verify(pair.public, challenge, answer.copyOf().also { it[5] = (it[5].toInt() xor 1).toByte() }))
    }

    @Test
    fun acceptsPlainEcdsaOnNistAndBrainpoolCurves() {
        check("secp256r1", "SHA256")
        check("brainpoolP256r1", "SHA256")
        check("secp384r1", "SHA384")
        check("brainpoolP320r1", "SHA1") // some documents use SHA-1 against ICAO's advice (docs/phase0/aa-ca.md)
    }
}
