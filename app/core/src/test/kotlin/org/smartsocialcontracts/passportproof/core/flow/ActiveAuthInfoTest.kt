package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.answeredChip
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.chip
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.dg14
import java.io.File
import java.math.BigInteger

class ActiveAuthInfoTest {
    private fun refusal(dg14: ByteArray?) = refusal { ActiveAuthInfo.hashSize(dg14) }

    private fun refusal(block: () -> Unit) = assertThrows(UnsupportedDocumentException::class.java, block).message!!

    @Test
    fun theChipsOfTheSyntheticDocumentsNameSha256() {
        for (profile in listOf("ecdsa_aa", "brainpool_aa")) assertEquals(profile, 32, ActiveAuthInfo.hashSize(chip(profile).dg14))
    }

    @Test
    fun theCircuitsTakeSha1AndSha256() {
        assertEquals(20, ActiveAuthInfo.hashSize(dg14("0.4.0.127.0.7.1.1.4.1.1")))
        assertEquals(32, ActiveAuthInfo.hashSize(dg14("0.4.0.127.0.7.1.1.4.1.3")))
        assertTrue(refusal(dg14("0.4.0.127.0.7.1.1.4.1.4")).contains("SHA-384"))
        assertTrue(refusal(dg14("1.2.3")).contains("1.2.3"))
    }

    @Test
    fun withoutAnAnswerFromDg14TheHashIsNotGuessed() {
        assertTrue(refusal(null).contains("DG14"))
        assertTrue(refusal(dg14(null)).contains("does not name its hash"))
    }

    @Test
    fun aDamagedDg14IsNotAnUnsupportedAlgorithm() {
        assertThrows(SodException::class.java) { ActiveAuthInfo.hashSize(byteArrayOf(0x6E, 0x03, 0x01, 0x02, 0x03)) }
    }

    // The hash is the one the chip's answer verifies with.

    private val answered = answeredChip("ecdsa_aa")
    private val key = SignerKey.fromDg15(answered.dg15!!) as SignerKey.Ec
    private val done = answered.activeAuth as ActiveAuthOutcome.Done

    /** The chip's own key is in passport.json: with it the test makes the answer of a chip that signs with SHA-1. */
    private fun sha1Answer(): ByteArray {
        val passport = MiniJson.parse(File(WitnessTestSupport.root, "tools/synthetic-passport/documents/ecdsa_aa/passport.json").readText()) as Map<*, *>
        val d = BigInteger(((passport["active_authentication"] as Map<*, *>)["private_key"] as Map<*, *>)["d"].toString().removePrefix("0x"), 16)
        val signer = ECDSASigner().apply { init(true, ECPrivateKeyParameters(d, ECDomainParameters(key.curve.parameters))) }
        val (r, s) = signer.generateSignature(Hashes.hash("sha1", done.challenge))
        return SignerKey.fixed(r, key.size) + SignerKey.fixed(s, key.size)
    }

    @Test
    fun theHashIsTheOneTheAnswerVerifiesWith() {
        assertEquals(32, ActiveAuthInfo.ecdsaHashSize(key, done.challenge, done.response, answered.dg14))
        assertEquals(20, ActiveAuthInfo.ecdsaHashSize(key, done.challenge, sha1Answer(), answered.dg14))
    }

    @Test
    fun dg14IsNotTrusted() {
        // Left out, or naming another hash than the one the chip used, it changes nothing
        assertEquals(32, ActiveAuthInfo.ecdsaHashSize(key, done.challenge, done.response, null))
        assertEquals(20, ActiveAuthInfo.ecdsaHashSize(key, done.challenge, sha1Answer(), dg14("0.4.0.127.0.7.1.1.4.1.3")))
    }

    @Test
    fun anAnswerForAnotherChallengeVerifiesWithNeitherHash() {
        val other = ByteArray(8) { 9 }
        assertTrue(refusal { ActiveAuthInfo.ecdsaHashSize(key, other, done.response, answered.dg14) }.contains("neither SHA-1 nor SHA-256"))
        assertTrue(refusal { ActiveAuthInfo.ecdsaHashSize(key, other, done.response, dg14("0.4.0.127.0.7.1.1.4.1.5")) }.contains("SHA-512"))
        assertTrue(refusal { ActiveAuthInfo.ecdsaHashSize(key, done.challenge, ByteArray(10), null) }.contains("neither SHA-1 nor SHA-256"))
    }
}
