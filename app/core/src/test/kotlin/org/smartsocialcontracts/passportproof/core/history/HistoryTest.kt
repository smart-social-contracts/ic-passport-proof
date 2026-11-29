package org.smartsocialcontracts.passportproof.core.history

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.flow.TestRequests

class HistoryTest {
    private val request = TestRequests.build(mask = 1 or 2 or 8, minAge = 21)

    @Test
    fun anEntrySaysWhoAskedWhatAndNothingAboutTheAnswer() {
        val entry = HistoryEntry.of(request, Outcome.ACCEPTED, timeMs = 1_795_000_000_000L)
        assertEquals("rrkah-fqaaa-aaaaa-aaaaq-cai", entry.requester)
        assertEquals("ryjl3-tyaaa-aaaaa-aaaba-cai", entry.registry)
        assertEquals("members", entry.label)
        assertTrue(entry.query.nationality && entry.query.ageAtLeast && entry.query.requiresChipAuth && !entry.query.notExpired)
        assertEquals(21, entry.query.minAge)
        assertEquals(false, entry.test)
    }

    @Test
    fun theHistoryRoundTrips() {
        val entries = listOf(
            HistoryEntry.of(request, Outcome.ACCEPTED, 3),
            HistoryEntry.of(TestRequests.build(mask = 0, minAge = 0), Outcome.UNCERTAIN, 2),
            HistoryEntry(1, "aaaaa-aa", "ryjl3-tyaaa-aaaaa-aaaba-cai", "Ünïcode label, long ".repeat(20), 4, 0, Outcome.REFUSED, test = true),
        )
        assertEquals(entries, HistoryCodec.decode(HistoryCodec.encode(entries)))
        assertEquals(emptyList<HistoryEntry>(), HistoryCodec.decode(HistoryCodec.encode(emptyList())))
    }

    @Test
    fun bytesThatAreNotAHistoryAreRefused() {
        val encoded = HistoryCodec.encode(listOf(HistoryEntry.of(request, Outcome.ACCEPTED, 3)))
        for (bad in listOf(byteArrayOf(), byteArrayOf(9), encoded.dropLast(1).toByteArray(), encoded + byteArrayOf(0), byteArrayOf(1, 127, 0, 0, 0))) {
            assertThrows(IllegalArgumentException::class.java) { HistoryCodec.decode(bad) }
        }
    }
}
