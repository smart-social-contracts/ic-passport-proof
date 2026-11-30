package org.smartsocialcontracts.passportproof.core.chip

import net.sf.scuba.smartcards.CardService
import net.sf.scuba.smartcards.CardServiceException
import net.sf.scuba.smartcards.CommandAPDU
import net.sf.scuba.smartcards.ResponseAPDU
import org.bouncycastle.crypto.engines.DESEngine
import org.bouncycastle.crypto.macs.ISO9797Alg3Mac
import org.bouncycastle.crypto.paddings.ISO7816d4Padding
import org.bouncycastle.crypto.params.KeyParameter
import org.jmrtd.BACKey
import org.jmrtd.Util
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec

/** A card that answers every command with the same status word, or fails every command. */
private class ScriptedCard(private val answer: (CommandAPDU) -> ResponseAPDU, private val lost: Boolean = false) : CardService() {
    var opened = false
    var closed = false
    val commands = mutableListOf<CommandAPDU>()
    override fun open() { opened = true; state = SESSION_STARTED_STATE }
    override fun isOpen() = opened && !closed
    override fun transmit(command: CommandAPDU): ResponseAPDU { commands.add(command); return answer(command) }
    override fun getATR() = ByteArray(0)
    override fun close() { closed = true }
    override fun isConnectionLost(e: Exception?) = lost
}

/**
 * A chip that does its half of Basic Access Control: it has no EF.CardAccess, so the reader must use BAC, answers GET
 * CHALLENGE, and checks the EXTERNAL AUTHENTICATE it gets against the keys of [seed]. Then it refuses, so nothing is read.
 */
private class BacChip(seed: ByteArray) {
    private val encryptionKey = Util.deriveKey(seed, Util.ENC_MODE)
    private val macKey = Util.deriveKey(seed, Util.MAC_MODE)
    private val challenge = ByteArray(8) { (it + 1).toByte() }

    /** The reader's EXTERNAL AUTHENTICATE held the chip's challenge, encrypted under K_ENC. */
    var challengeReturned = false

    /** Its MAC was the one K_MAC gives. */
    var macCorrect = false
    val card = ScriptedCard(::answer)

    private fun answer(command: CommandAPDU): ResponseAPDU = when {
        command.ins == INS_SELECT && command.p1 == SELECT_BY_NAME -> ResponseAPDU(OK)
        command.ins == INS_GET_CHALLENGE -> ResponseAPDU(challenge + OK)
        command.ins == INS_EXTERNAL_AUTHENTICATE -> {
            check(command.data)
            ResponseAPDU(byteArrayOf(0x63, 0x00))
        }
        else -> ResponseAPDU(byteArrayOf(0x6A, 0x82.toByte()))
    }

    private fun check(data: ByteArray) {
        val encrypted = data.copyOf(32)
        val cipher = Cipher.getInstance("DESede/CBC/NoPadding").apply { init(Cipher.DECRYPT_MODE, encryptionKey, IvParameterSpec(ByteArray(8))) }
        challengeReturned = cipher.doFinal(encrypted).copyOfRange(8, 16).contentEquals(challenge)
        val mac = ISO9797Alg3Mac(DESEngine(), 64, ISO7816d4Padding()).apply { init(KeyParameter(macKey.encoded)) }
        val expected = ByteArray(8)
        mac.update(encrypted, 0, encrypted.size)
        mac.doFinal(expected, 0)
        macCorrect = expected.contentEquals(data.copyOfRange(32, 40))
    }

    private companion object {
        const val INS_SELECT = 0xA4
        const val INS_GET_CHALLENGE = 0x84
        const val INS_EXTERNAL_AUTHENTICATE = 0x82
        const val SELECT_BY_NAME = 0x04
        val OK = byteArrayOf(0x90.toByte(), 0x00)
    }
}

class NfcChipReaderTest {
    private val passport = ToolPassport.rsaAa()
    private val noEvents: (ChipEvent) -> Unit = {}

    private fun okData() = ReplayChipReader(passport).read(passport.key, null, onEvent = noEvents)

    @Test
    fun policyGrowsTimeoutsAndShrinksReads() {
        val policy = RetryPolicy()
        assertEquals(listOf(8_000, 12_000, 16_000), (1..3).map(policy::timeoutMs))
        assertEquals(20_000, policy.timeoutMs(9))
        assertEquals(listOf(224, 160, 112), (1..3).map(policy::blockSize))
        assertEquals(listOf(300L, 600L, 900L), (1..3).map(policy::delayMs))
    }

    @Test
    fun retriesALostConnectionAndSucceeds() {
        val timeouts = mutableListOf<Int>()
        val blocks = mutableListOf<Int>()
        val events = mutableListOf<ChipEvent>()
        val sleeps = mutableListOf<Long>()
        var attempts = 0
        val reader = NfcChipReader(
            connector = { timeout -> timeouts.add(timeout); ScriptedCard({ ResponseAPDU(byteArrayOf(0x90.toByte(), 0)) }) },
            sleep = { sleeps.add(it) },
            attempt = { _, _, _, _, block, _ ->
                blocks.add(block)
                if (++attempts < 3) throw ChipException(ChipFailure.CONNECTION_LOST, "lost") else okData()
            },
        )
        reader.read(passport.key, null) { events.add(it) }
        assertEquals(listOf(8_000, 12_000, 16_000), timeouts)
        assertEquals(listOf(224, 160, 112), blocks)
        assertEquals(listOf(300L, 600L), sleeps)
        assertEquals(
            listOf(ChipEvent.Retrying(1, 3, ChipFailure.CONNECTION_LOST), ChipEvent.Retrying(2, 3, ChipFailure.CONNECTION_LOST)),
            events,
        )
    }

    @Test
    fun theChipIsAskedForItsPhotoOnlyWhenTheCallerSaysSoAndOnEveryRetry() {
        fun attemptsAskedFor(read: (NfcChipReader) -> Unit): List<Boolean> {
            val asked = mutableListOf<Boolean>()
            val reader = NfcChipReader(
                { ScriptedCard({ ResponseAPDU(byteArrayOf(0x90.toByte(), 0)) }) },
                sleep = {},
                attempt = { _, _, _, withPhoto, _, _ ->
                    asked.add(withPhoto)
                    if (asked.size < 3) throw ChipException(ChipFailure.CONNECTION_LOST, "lost") else okData()
                },
            )
            read(reader)
            return asked
        }
        assertEquals("not asked for unless said", listOf(false, false, false), attemptsAskedFor { it.read(passport.key, null) {} })
        assertEquals(listOf(false, false, false), attemptsAskedFor { it.read(passport.key, null, withPhoto = false) {} })
        assertEquals(listOf(true, true, true), attemptsAskedFor { it.read(passport.key, null, withPhoto = true) {} })
    }

    @Test
    fun givesUpAfterTheLastAttempt() {
        var attempts = 0
        val reader = NfcChipReader({ ScriptedCard({ ResponseAPDU(byteArrayOf(0x90.toByte(), 0)) }) }, sleep = {}, attempt = { _, _, _, _, _, _ ->
            attempts++
            throw ChipException(ChipFailure.TIMEOUT, "slow")
        })
        assertEquals(ChipFailure.TIMEOUT, assertThrows(ChipException::class.java) { reader.read(passport.key, null, onEvent = noEvents) }.failure)
        assertEquals(3, attempts)
    }

    @Test
    fun aWrongKeyIsNotRetried() {
        var attempts = 0
        val reader = NfcChipReader({ ScriptedCard({ ResponseAPDU(byteArrayOf(0x90.toByte(), 0)) }) }, sleep = {}, attempt = { _, _, _, _, _, _ ->
            attempts++
            throw ChipException(ChipFailure.ACCESS_DENIED, "wrong key")
        })
        assertEquals(ChipFailure.ACCESS_DENIED, assertThrows(ChipException::class.java) { reader.read(passport.key, null, onEvent = noEvents) }.failure)
        assertEquals(1, attempts)
    }

    @Test
    fun everyConnectionIsClosed() {
        val cards = mutableListOf<ScriptedCard>()
        val reader = NfcChipReader(
            { ScriptedCard({ ResponseAPDU(byteArrayOf(0x90.toByte(), 0)) }).also(cards::add) },
            sleep = {},
            attempt = { _, _, _, _, _, _ -> if (cards.size < 2) throw ChipException(ChipFailure.OTHER, "x") else okData() },
        )
        reader.read(passport.key, null, onEvent = noEvents)
        assertEquals(2, cards.size)
        assertTrue(cards.all { it.closed })
    }

    @Test
    fun aDocumentThatIsGoneAtConnectTimeIsRetried() {
        var connects = 0
        val reader = NfcChipReader(
            { if (++connects < 2) throw ChipException(ChipFailure.CONNECTION_LOST, "gone") else ScriptedCard({ ResponseAPDU(byteArrayOf(0x90.toByte(), 0)) }) },
            sleep = {},
            attempt = { _, _, _, _, _, _ -> okData() },
        )
        assertSame(ChipFailure.CONNECTION_LOST, ChipException(ChipFailure.CONNECTION_LOST, "").failure)
        reader.read(passport.key, null, onEvent = noEvents)
        assertEquals(2, connects)
    }

    // The real JMRTD flow against cards that misbehave. They check the wiring, not the cryptography.

    @Test
    fun aChipThatRefusesEverythingMeansAccessDenied() {
        val card = ScriptedCard({ ResponseAPDU(byteArrayOf(0x6A.toByte(), 0x82.toByte())) })
        val e = assertThrows(ChipException::class.java) { JmrtdChipReader.readOnce(card, passport.key, null, false, 224, onEvent = noEvents) }
        assertEquals(ChipFailure.ACCESS_DENIED, e.failure)
        assertTrue(card.commands.isNotEmpty())
    }

    @Test
    fun basicAccessControlRunsFromTypedDetailsAndFromAKeptKeyAlike() {
        // JMRTD's PassportService.doBAC takes only a BACKeySpec (the number and the dates): a key kept as bytes must still
        // reach the chip as the same GET CHALLENGE and EXTERNAL AUTHENTICATE, made with the keys the fields give.
        val seedFromFields = BACKey("L898902C<", "690806", "940623").key
        val typed = MrzKey.fromFields("L898902C", "690806", "940623").accessKey()
        val kept = ChipAccessKey(typed.mrzPassword, can = null)
        for ((what, key) in listOf("typed details" to typed, "a kept key" to kept)) {
            val chip = BacChip(seedFromFields)
            val e = assertThrows(what, ChipException::class.java) { JmrtdChipReader.readOnce(chip.card, key, null, false, 224, noEvents) }
            assertEquals(what, ChipFailure.ACCESS_DENIED, e.failure) // the scripted chip refuses once it has checked
            assertEquals(what, listOf(0x84, 0x82), chip.card.commands.map { it.ins }.filter { it == 0x84 || it == 0x82 }.distinct()) // JMRTD may repeat the EXTERNAL AUTHENTICATE
            assertTrue("$what: the chip's challenge is in what was sent", chip.challengeReturned)
            assertTrue("$what: the MAC is the one the fields give", chip.macCorrect)
        }
    }

    @Test
    fun aLostLinkIsReportedAsLost() {
        val card = ScriptedCard({ throw CardServiceException("Tag was lost") }, lost = true)
        val e = assertThrows(ChipException::class.java) { JmrtdChipReader.readOnce(card, passport.key, null, false, 224, onEvent = noEvents) }
        assertEquals(ChipFailure.CONNECTION_LOST, e.failure)
    }

    @Test
    fun requiresAnEightByteChallenge() {
        val card = ScriptedCard({ ResponseAPDU(byteArrayOf(0x90.toByte(), 0)) })
        assertThrows(IllegalArgumentException::class.java) { JmrtdChipReader.readOnce(card, passport.key, ByteArray(7), false, 224, onEvent = noEvents) }
    }
}
