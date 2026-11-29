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
import org.smartsocialcontracts.passportproof.core.flow.MemoryFirstVersion
import org.smartsocialcontracts.passportproof.core.flow.asKeptByTheFirstVersion
import org.smartsocialcontracts.passportproof.core.ic.toHex

class DocumentsTest {
    private fun read(passport: ToolPassport): ChipData = ReplayChipReader(passport).read(passport.key, null) {}

    private val first = read(ToolPassport.rsaAa())
    private val second = read(ToolPassport.noAa())
    private val storage = MemoryDocumentStorage()
    private var now = 1_000L
    private val firstVersion = MemoryFirstVersion()
    private val documents = Documents(storage, firstVersion, clock = { now++ })

    @Test
    fun severalDocumentsAreKeptAndEachIsFoundByItsChip() {
        assertEquals(0, documents.count)
        val a = documents.remember(DocumentOpening.from(first), "Mine", showName = false)
        val b = documents.remember(DocumentOpening.from(second), "Second passport", showName = true)
        assertEquals(2, documents.count)

        // A new list over the same storage reads them back, in the order they were remembered.
        val again = Documents(storage, MemoryFirstVersion()).all()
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
        assertNull("no photo unless the user asked for it", document.photo)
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
    fun theSingleOpeningOfTheFirstVersionMovesIntoTheListWhenItIsUnlocked() {
        // What version 0.1.0-rc.1 kept: one encoded opening, with DG1 in it.
        val old = DocumentOpening.from(first)
        firstVersion.kept = old.asKeptByTheFirstVersion()
        assertEquals("it counts as a kept document before it is moved", 1, documents.count)

        documents.moveFirstVersion()
        assertNull("the old file is gone", firstVersion.kept)
        assertEquals(1, documents.count)
        val moved = documents.all().single()
        assertEquals("the document is still registered under the same leaf", old.leaf, documents.find(first)!!.opening(first).leaf)
        assertEquals("UTO", moved.country)
        assertEquals("", moved.nickname)
        assertNull("the name in the old opening's DG1 is not carried over", moved.name)
        assertTrue(!String(storage.records.values.single(), Charsets.ISO_8859_1).contains("SPECIMEN"))

        documents.moveFirstVersion()
        assertEquals("moving again moves nothing", 1, documents.all().size)
    }

    @Test
    fun aFirstVersionFileThatCannotBeOpenedIsDeletedNotMoved() {
        firstVersion.kept = byteArrayOf(9, 9, 9)
        documents.moveFirstVersion()
        assertNull(firstVersion.kept)
        assertEquals(0, documents.count)
    }

    @Test
    fun whenTheListCannotBeWrittenTheFirstVersionFileStays() {
        // The key of the list refuses (the screen lock was not confirmed in time): nothing may be lost.
        val refusing = object : DocumentStorage by storage {
            override fun write(id: String, record: ByteArray): Unit = throw IllegalStateException("locked")
        }
        val kept = DocumentOpening.from(first).asKeptByTheFirstVersion()
        firstVersion.kept = kept
        assertThrows(IllegalStateException::class.java) { Documents(refusing, firstVersion).moveFirstVersion() }
        assertTrue(kept.contentEquals(firstVersion.kept))
    }

    @Test
    fun onAPhoneWithoutAScreenLockTheFirstVersionFileIsDeleted() {
        // It holds DG1 under a key that asks for nothing, and the list, which needs a screen lock, cannot take it.
        firstVersion.kept = DocumentOpening.from(first).asKeptByTheFirstVersion()
        assertTrue(documents.dropFirstVersion())
        assertNull(firstVersion.kept)
        assertEquals(0, documents.count)
        assertTrue("nothing to drop the second time", !documents.dropFirstVersion())
        assertTrue("it was not moved into the list either", storage.records.isEmpty())
    }

    @Test
    fun deleteAllRemovesWhatCanNoLongerBeOpenedAndWhatTheFirstVersionLeft() {
        documents.remember(DocumentOpening.from(first), "Mine", showName = false)
        // A record whose key is gone (the screen lock was removed) cannot be listed, but it is still there to delete.
        storage.records["0000000009999-unreadable"] = byteArrayOf(9, 9, 9)
        firstVersion.kept = DocumentOpening.from(second).asKeptByTheFirstVersion()
        assertEquals("one document can be listed", 1, documents.all().size)
        assertEquals("three things are kept", 3, documents.count)

        documents.deleteAll()
        assertEquals(0, documents.count)
        assertTrue(storage.records.isEmpty())
        assertNull(firstVersion.kept)
    }

    @Test
    fun theSameDocumentRememberedTwiceLeavesTwoRecordsThatDoNotLookAlike() {
        // The hash that recognises the chip is salted with the record's own salt.
        val a = documents.remember(DocumentOpening.from(first), "One", showName = false)
        val b = documents.remember(DocumentOpening.from(first), "Two", showName = false)
        assertTrue(a.isFor(first) && b.isFor(first))
        assertTrue(!a.fingerprint.contentEquals(b.fingerprint))
    }

    @Test
    fun aRecordThatCannotBeReadIsTreatedAsNotThere() {
        documents.remember(DocumentOpening.from(first), "Mine", showName = false)
        storage.records["0000000009999-bad"] = byteArrayOf(9, 9, 9)
        assertEquals(1, documents.all().size)
        assertThrows(IllegalArgumentException::class.java) { RememberedDocument.decode("x", storage.records.values.first().dropLast(1).toByteArray()) }
    }
}
