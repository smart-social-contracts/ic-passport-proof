package org.smartsocialcontracts.passportproof.core.flow

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.chip
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.dg14

class ActiveAuthInfoTest {
    private fun refusal(dg14: ByteArray?) = assertThrows(UnsupportedDocumentException::class.java) { ActiveAuthInfo.hashSize(dg14) }.message!!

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
}
