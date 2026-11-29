package org.smartsocialcontracts.passportproof.core.documents

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.chip.ReplayChipReader
import org.smartsocialcontracts.passportproof.core.chip.ToolPassport
import org.smartsocialcontracts.passportproof.core.flow.DocumentOpening
import org.smartsocialcontracts.passportproof.core.flow.MemoryDocumentStorage
import org.smartsocialcontracts.passportproof.core.flow.asKeptByTheFirstVersion
import org.smartsocialcontracts.passportproof.core.ic.toHex

class DocumentsTest {
    private fun read(passport: ToolPassport): ChipData = ReplayChipReader(passport).read(passport.key, null) {}

    private val first = read(ToolPassport.rsaAa())
    private val second = read(ToolPassport.noAa())
    private val storage = MemoryDocumentStorage()
    private var now = 1_000L
    private val documents = Documents(storage, clock = { now++ })

    @Test
    fun severalDocumentsAreKeptAndEachIsFoundByItsChip() {
        assertEquals(0, documents.count)
        val a = documents.remember(DocumentOpening.from(first), "Mine", showName = false)
        val b = documents.remember(DocumentOpening.from(second), "Second passport", showName = true)
        assertEquals(2, documents.count)

        // A new list over the same storage reads them back, in the order they were remembered.
        val again = Documents(storage).all()
        assertEquals(listOf("Mine", "Second passport"), again.map { it.nickname })
        assertEquals(listOf(a.id, b.id), again.map { it.id })
        assertEquals(a.salt, again[0].salt)
        assertEquals(a.privateNullifier, again[0].privateNullifier)

        assertEquals(a.id, documents.find(first)!!.id)
        assertEquals(b.id, documents.find(second)!!.id)
        documents.delete(a)
        assertNull("a deleted document is no longer found", documents.find(first))
        assertNotNull(documents.find(second))
        documents.deleteAll()
        assertEquals(0, documents.count)
    }

    @Test
    fun anEntryShowsCountryExpiryAndTheEndOfTheNumberOnly() {
        val document = documents.remember(DocumentOpening.from(first), "Mine", showName = false)
        assertEquals("UTO", document.country)
        assertEquals("350101", document.expiry)
        assertEquals("00A", document.numberTail)
        assertNull(document.name)
        assertNull("the photo comes with a later version", document.photo)
    }

    @Test
    fun whatIsKeptHoldsNeitherTheNameNorTheNumberNorDg1() {
        documents.remember(DocumentOpening.from(first), "Mine", showName = false)
        val record = storage.records.values.single()
        val text = String(record, Charsets.ISO_8859_1)
        for (personal in listOf("SPECIMEN", "SYNTHETIC", "ALPHA", "X0000000A", "900101")) {
            assertTrue("the record must not contain $personal", !text.contains(personal))
        }
        assertTrue("DG1 is not kept", !record.toHex().contains(first.dg1.toHex()))
        assertTrue("DG15 is not kept", !record.toHex().contains(first.dg15!!.toHex()))
    }

    @Test
    fun theNameIsKeptOnlyWhileTheUserAsksForItAndTurningItOffDeletesIt() {
        var document = documents.remember(DocumentOpening.from(first), "Mine", showName = true)
        assertEquals("SYNTHETIC ALPHA SPECIMEN", document.name)
        assertTrue(String(storage.records.values.single(), Charsets.ISO_8859_1).contains("SPECIMEN"))

        document = documents.showName(document, false)
        assertNull(document.name)
        assertNull(documents.all().single().name)
        assertTrue("the stored name is gone", !String(storage.records.values.single(), Charsets.ISO_8859_1).contains("SPECIMEN"))

        // DG1 is not kept, so turning the name on shows it from the next read of the chip on.
        document = documents.showName(document, true)
        assertNull(document.name)
        assertNull("another document does not fill it in", documents.seen(document, second).name)
        document = documents.seen(document, first)
        assertEquals("SYNTHETIC ALPHA SPECIMEN", document.name)
        assertEquals("SYNTHETIC ALPHA SPECIMEN", documents.all().single().name)
    }

    @Test
    fun aDocumentWhoseNameIsNotWantedStaysWithoutOneWhenRead() {
        val document = documents.remember(DocumentOpening.from(first), "Mine", showName = false)
        assertNull(documents.seen(document, first).name)
    }

    @Test
    fun aRememberedDocumentOpensTheSameLeafSoRegistrationIsSkipped() {
        val opening = DocumentOpening.from(first)
        val document = documents.remember(opening, "Mine", showName = false)
        assertEquals(opening.leaf, document.opening(first).leaf)
        assertTrue(document.isFor(first))
        assertTrue(!document.isFor(second))
        assertThrows(IllegalArgumentException::class.java) { document.opening(second) }
    }

    @Test
    fun aRenamedDocumentKeepsEverythingElse() {
        val document = documents.remember(DocumentOpening.from(first), "Mine", showName = true)
        val renamed = documents.rename(document, "Work passport")
        val stored = documents.all().single()
        assertEquals("Work passport", stored.nickname)
        assertEquals(document.id, renamed.id)
        assertEquals(document.name, stored.name)
        assertEquals(document.opening(first).leaf, stored.opening(first).leaf)
    }

    @Test
    fun theSingleOpeningOfTheFirstVersionMovesIntoTheList() {
        // What version 0.1.0-rc.1 kept: one encoded opening, with DG1 in it.
        val old = DocumentOpening.from(first)
        val kept = old.asKeptByTheFirstVersion()

        val moved = documents.remember(DocumentOpening.decode(kept), nickname = "", showName = false)
        assertEquals("the document is still registered under the same leaf", old.leaf, documents.find(first)!!.opening(first).leaf)
        assertEquals("UTO", moved.country)
        assertNull("the name in the old opening's DG1 is not carried over", moved.name)
        assertTrue(!String(storage.records.values.single(), Charsets.ISO_8859_1).contains("SPECIMEN"))
    }

    @Test
    fun aRecordThatCannotBeReadIsTreatedAsNotThere() {
        documents.remember(DocumentOpening.from(first), "Mine", showName = false)
        storage.records["0000000009999-bad"] = byteArrayOf(9, 9, 9)
        assertEquals(1, documents.all().size)
        assertThrows(IllegalArgumentException::class.java) { RememberedDocument.decode("x", storage.records.values.first().dropLast(1).toByteArray()) }
    }
}
