package org.smartsocialcontracts.passportproof.core.chip

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.jmrtd.lds.icao.DG15File
import java.io.ByteArrayInputStream
import java.security.KeyPairGenerator

class ChipChecksTest {
    private val challenge = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)

    private fun read(passport: ToolPassport, aaChallenge: ByteArray? = challenge) =
        ReplayChipReader(passport).read(passport.key, aaChallenge) {}

    @Test
    fun aGenuineReadPasses() {
        val data = read(ToolPassport.rsaAa())
        assertEquals(emptyList<String>(), ChipChecks.problems(data))
        assertTrue(data.activeAuth is ActiveAuthOutcome.Done)
    }

    @Test
    fun aDocumentWithoutAaIsMarkedNotSupported() {
        val data = read(ToolPassport.noAa())
        assertEquals(emptyList<String>(), ChipChecks.problems(data))
        assertTrue(data.activeAuth is ActiveAuthOutcome.NotSupported)
        assertNull(data.dg15)
    }

    @Test
    fun withoutAChallengeAaIsSkipped() {
        val data = read(ToolPassport.rsaAa(), aaChallenge = null)
        assertTrue(data.activeAuth is ActiveAuthOutcome.Skipped)
        assertEquals(emptyList<String>(), ChipChecks.problems(data))
    }

    @Test
    fun aWrongAaAnswerIsCaught() {
        val passport = ToolPassport.rsaAa()
        val data = ReplayChipReader(passport, flipAaBit = true).read(passport.key, challenge) {}
        assertEquals(listOf("The chip's answer to the authentication challenge is not valid."), ChipChecks.problems(data))
    }

    @Test
    fun anAnswerToAnotherChallengeIsCaught() {
        val passport = ToolPassport.rsaAa()
        val real = read(passport)
        val old = ActiveAuthOutcome.Done(challenge, passport.aaResponse(byteArrayOf(9, 9, 9, 9, 9, 9, 9, 9)))
        val replayed = ChipData(real.com, real.sod, real.dg1, real.dg15, real.access, old)
        assertEquals(1, ChipChecks.problems(replayed).size)
    }

    @Test
    fun aDamagedFileDoesNotMatchTheSod() {
        val data = read(ToolPassport.rsaAa())
        val damagedDg1 = data.dg1.copyOf().also { it[it.size - 3] = (it[it.size - 3].toInt() xor 1).toByte() }
        val problems = ChipChecks.problems(ChipData(data.com, data.sod, damagedDg1, data.dg15, data.access, data.activeAuth))
        assertTrue(problems.single().contains("DG1"))
        val damagedDg15 = data.dg15!!.copyOf().also { it[it.size - 3] = (it[it.size - 3].toInt() xor 1).toByte() }
        assertTrue(ChipChecks.problems(ChipData(data.com, data.sod, data.dg1, damagedDg15, data.access, data.activeAuth)).any { it.contains("DG15") })
    }

    @Test
    fun aMissingDg15OfADocumentThatHasOneIsCaught() {
        val data = read(ToolPassport.rsaAa())
        val withoutKey = ChipData(data.com, data.sod, data.dg1, null, data.access, ActiveAuthOutcome.NotSupported)
        assertTrue(ChipChecks.problems(withoutKey).any { it.contains("was not read") })
    }

    @Test
    fun garbageSodIsReportedNotThrown() {
        val data = read(ToolPassport.rsaAa())
        assertEquals(1, ChipChecks.problems(ChipData(data.com, ByteArray(40), data.dg1, data.dg15, data.access, data.activeAuth)).size)
    }

    @Test
    fun verifierRejectsAnswersForOtherKeysOrLengths() {
        val a = ToolPassport.rsaAa()
        val response = a.aaResponse(challenge)
        val keyA = DG15File(ByteArrayInputStream(a.dg15)).publicKey
        val keyB = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair().public
        assertTrue(ActiveAuthVerifier.verify(keyA, challenge, response))
        assertFalse(ActiveAuthVerifier.verify(keyB, challenge, response))
        assertFalse(ActiveAuthVerifier.verify(keyA, challenge, response + byteArrayOf(0)))
        assertFalse(ActiveAuthVerifier.verify(keyA, challenge, ByteArray(0)))
        assertFalse(ActiveAuthVerifier.verify(keyA, challenge, ByteArray(response.size)))
    }

    @Test
    fun bothFormsOfTheIsoSignatureVerify() {
        // ISO 9796-2 sends the smaller of F^d and n - F^d; the tool sends F^d. A chip may do either.
        val passport = ToolPassport.rsaAa()
        val key = DG15File(ByteArrayInputStream(passport.dg15)).publicKey
        assertTrue(ActiveAuthVerifier.verify(key, challenge, passport.aaResponse(challenge, smallerOfTwo = false)))
        assertTrue(ActiveAuthVerifier.verify(key, challenge, passport.aaResponse(challenge, smallerOfTwo = true)))
    }
}
