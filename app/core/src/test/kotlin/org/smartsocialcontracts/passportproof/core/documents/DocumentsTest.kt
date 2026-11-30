package org.smartsocialcontracts.passportproof.core.documents

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.chip.ChipException
import org.smartsocialcontracts.passportproof.core.chip.ChipFailure
import org.smartsocialcontracts.passportproof.core.chip.ReplayChipReader
import org.smartsocialcontracts.passportproof.core.chip.ToolPassport
import org.smartsocialcontracts.passportproof.core.flow.DocumentOpening
import org.smartsocialcontracts.passportproof.core.flow.MemoryDocumentStorage
import org.smartsocialcontracts.passportproof.core.flow.MemoryFirstVersion
import org.smartsocialcontracts.passportproof.core.flow.asKeptByTheFirstVersion
import org.smartsocialcontracts.passportproof.core.ic.toHex
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.math.BigInteger

class DocumentsTest {
    private fun read(passport: ToolPassport): ChipData = ReplayChipReader(passport).read(passport.key, null) {}

    private val firstPassport = ToolPassport.rsaAa()
    private val secondPassport = ToolPassport.noAa()
    private val first = read(firstPassport)
    private val second = read(secondPassport)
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
        // With the key kept: it is in the record, and it is made of the number and the dates without giving them away.
        documents.remember(DocumentOpening.from(first), "Mine", showName = false, readWith = firstPassport.key)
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
        assertNull("another document does not fill it in", documents.seen(document, second, null).name)
        document = documents.seen(document, first, null)
        assertEquals("SYNTHETIC ALPHA SPECIMEN", document.name)
        assertEquals("SYNTHETIC ALPHA SPECIMEN", documents.all().single().name)
    }

    @Test
    fun aDocumentWhoseNameIsNotWantedStaysWithoutOneWhenRead() {
        val document = documents.remember(DocumentOpening.from(first), "Mine", showName = false)
        assertNull(documents.seen(document, first, null).name)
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
        val document = documents.remember(DocumentOpening.from(first), "Mine", showName = true, readWith = firstPassport.key)
        val renamed = documents.rename(document, "Work passport")
        val stored = documents.all().single()
        assertEquals("Work passport", stored.nickname)
        assertEquals(document.id, renamed.id)
        assertEquals(document.name, stored.name)
        assertEquals(document.opening(first).leaf, stored.opening(first).leaf)
        assertEquals("renaming does not lose the key", firstPassport.key, stored.chipKey)
        assertEquals("nor does turning the name off", firstPassport.key, documents.showName(stored, false).chipKey)
    }

    // The key that opens the chip.

    private fun fixed(value: BigInteger): ByteArray = value.toByteArray().takeLast(32).toByteArray().let { ByteArray(32 - it.size) + it }

    /** A record as version 1 of the format wrote it: the fields up to the fingerprint, and no chip key. */
    private fun recordOfTheFirstFormat(document: RememberedDocument): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).apply {
            writeByte(1)
            writeUTF(document.nickname); writeUTF(document.country); writeUTF(document.expiry); writeUTF(document.numberTail)
            writeBoolean(document.showName); writeUTF(document.name.orEmpty())
            writeInt(0)
            write(fixed(document.salt)); write(fixed(document.privateNullifier)); write(document.fingerprint)
        }
        return out.toByteArray()
    }

    private fun assertSameChip(expected: ChipData, actual: ChipData) {
        assertArrayEquals(expected.com, actual.com)
        assertArrayEquals(expected.sod, actual.sod)
        assertArrayEquals(expected.dg1, actual.dg1)
        assertArrayEquals(expected.dg15, actual.dg15)
        assertEquals(expected.access, actual.access)
    }

    @Test
    fun aKeptKeyComesBackFromTheStorageAndOpensTheChipLikeTheTypedDetails() {
        documents.remember(DocumentOpening.from(first), "Mine", showName = false, readWith = firstPassport.key)
        val stored = Documents(storage, MemoryFirstVersion()).all().single()
        assertEquals(firstPassport.key, stored.chipKey)
        assertTrue(stored.keepChipKey)

        // No camera and no typing: the chip gives the same files as it does for the typed details.
        val typed = ReplayChipReader(firstPassport).read(firstPassport.typed.accessKey(), null) {}
        val viaStoredKey = ReplayChipReader(firstPassport).read(stored.chipKey!!, null) {}
        assertSameChip(typed, viaStoredKey)
        assertTrue("and it is the remembered document", stored.isFor(viaStoredKey))
    }

    @Test
    fun theKeyOfAnotherDocumentDoesNotOpenTheChip() {
        val refused = assertThrows(ChipException::class.java) { ReplayChipReader(firstPassport).read(secondPassport.key, null) {} }
        assertEquals(ChipFailure.ACCESS_DENIED, refused.failure)
    }

    @Test
    fun theCanOfAnIdCardIsKeptWithTheKey() {
        val typed = firstPassport.typed
        val withCan = MrzKey.fromFields(typed.documentNumber, typed.birthDate, typed.expiryDate, can = "123456").accessKey()
        documents.remember(DocumentOpening.from(first), "Card", showName = false, readWith = withCan)
        assertEquals("123456", documents.all().single().chipKey!!.can)
        assertEquals(withCan, documents.all().single().chipKey)
    }

    @Test
    fun theKeyIsKeptByDefaultAndOnlyAsAskedFor() {
        val kept = documents.remember(DocumentOpening.from(first), "Mine", showName = false, readWith = firstPassport.key)
        assertTrue(kept.keepChipKey)
        assertEquals(firstPassport.key, kept.chipKey)

        val notKept = documents.remember(DocumentOpening.from(second), "Other", showName = false, readWith = secondPassport.key, keepChipKey = false)
        assertTrue(!notKept.keepChipKey)
        assertNull("the switch was off when the document was remembered", notKept.chipKey)
        assertTrue("nothing of the key is written", !storage.records.getValue(notKept.id).toHex().contains(secondPassport.key.mrzPassword.toHex()))
    }

    @Test
    fun switchingTheKeyOffDeletesItAtOnceAndARereadDoesNotBringItBack() {
        val document = documents.remember(DocumentOpening.from(first), "Mine", showName = false, readWith = firstPassport.key)
        assertTrue(storage.records.getValue(document.id).toHex().contains(firstPassport.key.mrzPassword.toHex()))

        val off = documents.keepChipKey(document, false)
        assertNull(off.chipKey)
        assertTrue(!documents.all().single().keepChipKey)
        assertNull(documents.all().single().chipKey)
        assertTrue("the stored record no longer holds the key", !storage.records.getValue(document.id).toHex().contains(firstPassport.key.mrzPassword.toHex()))

        assertNull("reading with typed details does not store it again", documents.seen(off, first, firstPassport.key).chipKey)
        assertNull(documents.all().single().chipKey)
    }

    @Test
    fun switchingTheKeyOnAgainWaitsForTheNextReadWithTypedDetails() {
        val off = documents.keepChipKey(documents.remember(DocumentOpening.from(first), "Mine", showName = false, readWith = firstPassport.key), false)
        val on = documents.keepChipKey(off, true)
        assertTrue(on.keepChipKey)
        assertNull("there is nothing to keep until the chip is read with typed details", on.chipKey)

        assertNull("another document's key is not taken for this one", documents.seen(on, second, secondPassport.key).chipKey)
        assertEquals(firstPassport.key, documents.seen(on, first, firstPassport.key).chipKey)
        assertEquals(firstPassport.key, documents.all().single().chipKey)
    }

    @Test
    fun aKeyThatTheChipRefusedIsReplacedByTheOneThatWorked() {
        // The stored key did not open the chip; typed details did.
        val document = documents.remember(DocumentOpening.from(first), "Mine", showName = false, readWith = secondPassport.key)
        assertEquals(firstPassport.key, documents.seen(document, first, firstPassport.key).chipKey)
        assertEquals(firstPassport.key, documents.all().single().chipKey)
    }

    @Test
    fun readingWithTheStoredKeyWritesNothing() {
        // Writing needs the screen lock confirmed a moment ago; reading with the key that is stored must not ask for it.
        val document = documents.remember(DocumentOpening.from(first), "Mine", showName = false, readWith = firstPassport.key)
        val refusing = object : DocumentStorage by storage {
            override fun write(id: String, record: ByteArray): Unit = throw IllegalStateException("locked")
        }
        assertEquals(document.id, Documents(refusing, firstVersion).seen(document, first, firstPassport.key).id)
    }

    @Test
    fun aRecordFromBeforeTheKeyReadsAsKeepingItWithNoneKnownAndTheNextTypedReadFillsItIn() {
        val written = documents.remember(DocumentOpening.from(first), "Mine", showName = true)
        storage.records[written.id] = recordOfTheFirstFormat(written)
        assertEquals("the stand-in record is of the old format", 1, storage.records.getValue(written.id)[0].toInt())

        val old = Documents(storage, MemoryFirstVersion()).all().single()
        assertTrue("the maintainer's default: keeping the key is on", old.keepChipKey)
        assertNull("there is none to be had until a typed read", old.chipKey)
        assertEquals(written.nickname, old.nickname)
        assertEquals(written.country, old.country)
        assertEquals(written.numberTail, old.numberTail)
        assertEquals("still registered under the same leaf", written.opening(first).leaf, old.opening(first).leaf)

        assertEquals(firstPassport.key, documents.seen(old, first, firstPassport.key).chipKey)
        val again = documents.all().single()
        assertEquals("the record was written again in the newest format (answering without the chip made it version 4)", 4, storage.records.getValue(again.id)[0].toInt())
        assertEquals(firstPassport.key, again.chipKey)
        assertEquals(written.opening(first).leaf, again.opening(first).leaf)
    }

    @Test
    fun aKeyCannotBeKeptForARecordThatDoesNotWantIt() {
        val document = documents.remember(DocumentOpening.from(first), "Mine", showName = false, keepChipKey = false)
        assertThrows(IllegalArgumentException::class.java) { document.copy(chipKey = firstPassport.key) }
    }

    // Answering without the chip (the maintainer's decision of 29-30 Nov 2026): off unless the user turns it on, per document.

    private val personal = listOf("SPECIMEN", "SYNTHETIC", "ALPHA", "X0000000A", "900101")

    @Test
    fun theChipsFilesAreKeptOnlyForADocumentThatTheUserLetAnswerWithoutItsChip() {
        val plain = documents.remember(DocumentOpening.from(first), "Mine", showName = false)
        assertFalse("off unless the user turns it on", plain.answerWithoutChip)
        assertNull(plain.chipFiles)
        assertNull("so there is nothing to answer from", plain.keptOpening())
        documents.delete(plain)

        // One document with a chip key (DG15) and one without: both come back from what is stored, as after the app was closed.
        for (chip in listOf(first, second)) {
            val opening = DocumentOpening.from(chip)
            val answering = documents.remember(opening, "Answers", showName = false, answerWithoutChip = true)
            val stored = Documents(storage, MemoryFirstVersion()).all().single { it.id == answering.id }
            assertTrue(stored.answerWithoutChip)
            assertArrayEquals(chip.dg1, stored.chipFiles!!.dg1)
            assertArrayEquals(chip.dg15, stored.chipFiles!!.dg15)
            assertEquals("what is kept opens the leaf that was registered", opening.leaf, stored.keptOpening()!!.leaf)
            assertEquals(opening.privateNullifier, stored.keptOpening()!!.privateNullifier)
            assertTrue("it is DG1 itself that is kept, in the sealed record", storage.records.getValue(answering.id).toHex().contains(chip.dg1.toHex()))
            assertTrue("nothing else of the chip: not its security file", !storage.records.getValue(answering.id).toHex().contains(chip.sod.toHex().take(200)))
        }
    }

    @Test
    fun turningAnswerWithoutTheChipOffDeletesTheChipsFilesAtOnce() {
        val answering = documents.remember(DocumentOpening.from(first), "Mine", showName = false, answerWithoutChip = true)
        assertTrue(String(storage.records.getValue(answering.id), Charsets.ISO_8859_1).contains("X0000000A"))

        val off = documents.answerWithoutChip(answering, false)
        assertFalse(off.answerWithoutChip)
        assertNull(off.chipFiles)
        assertNull(off.keptOpening())
        val record = storage.records.getValue(answering.id)
        assertTrue("DG1 is gone from what is stored", !record.toHex().contains(first.dg1.toHex()))
        assertTrue("and DG15", !record.toHex().contains(first.dg15!!.toHex()))
        for (word in personal) assertTrue("the record must not contain $word", !String(record, Charsets.ISO_8859_1).contains(word))
        assertNull(Documents(storage, MemoryFirstVersion()).all().single().chipFiles)
        assertEquals("the document itself stays, and is still found by its chip", answering.id, documents.find(first)!!.id)
    }

    @Test
    fun turnedOnLaterTheFilesAreKeptFromTheNextReadOfThatChipAndOfNoOther() {
        val plain = documents.remember(DocumentOpening.from(first), "Mine", showName = false)
        val on = documents.answerWithoutChip(plain, true)
        assertTrue(on.answerWithoutChip)
        assertNull("DG1 is not on the phone, so nothing is kept yet", on.chipFiles)
        assertTrue(!storage.records.getValue(plain.id).toHex().contains(first.dg1.toHex()))

        assertNull("another passport's read fills in nothing", documents.seen(on, second, readWith = null).chipFiles)
        val seen = documents.seen(on, first, readWith = null)
        assertArrayEquals(first.dg1, seen.chipFiles!!.dg1)
        val stored = Documents(storage, MemoryFirstVersion()).all().single()
        assertArrayEquals(first.dg15, stored.chipFiles!!.dg15)
        assertEquals(DocumentOpening.from(first, plain.salt).leaf, stored.keptOpening()!!.leaf)
    }

    @Test
    fun aDocumentThatDoesNotAnswerWithoutItsChipKeepsNothingOfARead() {
        val plain = documents.remember(DocumentOpening.from(first), "Mine", showName = false)
        val before = storage.records.getValue(plain.id).copyOf()
        assertNull(documents.seen(plain, first, readWith = null).chipFiles)
        assertArrayEquals("nothing was written", before, storage.records.getValue(plain.id))
    }

    @Test
    fun aRecordFromBeforeTheSwitchReadsAsOneThatDoesNotAnswerWithoutItsChip() {
        // Version 3, as the app wrote it before this existed: the same fields without the two at the end.
        val now = documents.remember(DocumentOpening.from(first), "Mine", showName = true, readWith = firstPassport.key)
        val written = now.encode()
        assertEquals(4, written[0].toInt())
        val old = RememberedDocument.decode(now.id, byteArrayOf(3) + written.copyOfRange(1, written.size - 2))
        assertFalse(old.answerWithoutChip)
        assertNull(old.chipFiles)
        assertEquals("Mine", old.nickname)
        assertEquals(now.name, old.name)
        assertEquals(now.chipKey, old.chipKey)
        assertEquals("it is written in the newest format when it is next saved", 4, old.encode()[0].toInt())
    }

    @Test
    fun theChipsFilesCannotBeKeptForARecordThatDoesNotWantThem() {
        val answering = documents.remember(DocumentOpening.from(first), "Mine", showName = false, answerWithoutChip = true)
        assertThrows(IllegalArgumentException::class.java) { answering.copy(answerWithoutChip = false) }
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
        assertTrue("it keeps a key, and has none until the next typed read", moved.keepChipKey && moved.chipKey == null)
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
