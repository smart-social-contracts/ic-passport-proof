package org.smartsocialcontracts.passportproof.core.documents

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.chip.PhotoOutcome
import org.smartsocialcontracts.passportproof.core.chip.ReplayChipReader
import org.smartsocialcontracts.passportproof.core.chip.ToolPassport
import org.smartsocialcontracts.passportproof.core.flow.DocumentOpening
import org.smartsocialcontracts.passportproof.core.flow.MemoryDocumentStorage
import org.smartsocialcontracts.passportproof.core.flow.MemoryFirstVersion
import org.smartsocialcontracts.passportproof.core.ic.toHex
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/**
 * "Show photo" (R9, the maintainer's decision of 29 Nov 2026): off by default; turned on, the small picture made from
 * the chip's DG2 is kept in the same sealed record as the name, and turning it off, deleting the document or deleting
 * everything removes it. The small picture is a marker here (making it is `FacePhotos`' job, tested in PhotoTest), so
 * that what is stored can be looked for in the record.
 */
class DocumentPhotoTest {
    private val thumbnail = "A-SMALL-JPEG-OF-A-MADE-UP-FACE".toByteArray()
    private val storage = MemoryDocumentStorage()
    private var now = 1_000L
    private val documents = Documents(storage, MemoryFirstVersion(), clock = { now++ })

    private fun read(name: String, withPhoto: Boolean): ChipData = ToolPassport.withPhoto(name).let { ReplayChipReader(it).read(it.key, null, withPhoto) {} }

    private val withPhoto = read("rsa_aa_jpeg", withPhoto = true)
    private val withoutPhoto = read("rsa_aa_jpeg", withPhoto = false)
    private val another = read("ecdsa_noaa_j2k", withPhoto = true)

    private fun record() = String(storage.records.values.single(), Charsets.ISO_8859_1)

    @Test
    fun theSwitchIsOffByDefaultAndNothingOfThePhotoIsKept() {
        // Even handed a picture, a document whose switch is off keeps none.
        val document = documents.remember(DocumentOpening.from(withPhoto), "Mine", showName = false, photo = thumbnail)
        assertFalse(document.showPhoto)
        assertNull(document.photo)
        assertFalse(record().contains(String(thumbnail)))
    }

    @Test
    fun turnedOnAtAddingTheSmallPictureIsKeptAndComesBack() {
        val document = documents.remember(DocumentOpening.from(withPhoto), "Mine", showName = false, showPhoto = true, photo = thumbnail)
        assertTrue(document.showPhoto)
        assertArrayEquals(thumbnail, document.photo)
        val stored = Documents(storage, MemoryFirstVersion()).all().single()
        assertTrue(stored.showPhoto)
        assertArrayEquals(thumbnail, stored.photo)
    }

    @Test
    fun theRecordHoldsTheSmallPictureAndNothingOfTheDg2() {
        documents.remember(DocumentOpening.from(withPhoto), "Mine", showName = false, showPhoto = true, photo = thumbnail)
        val record = storage.records.values.single()
        val dg2 = (withPhoto.photo as PhotoOutcome.Read).dg2
        assertTrue(record.toHex().contains(thumbnail.toHex()))
        for (start in listOf(0, 50, 500, 5000, 13000)) {
            assertFalse("a piece of DG2 is in the record", record.toHex().contains(dg2.copyOfRange(start, start + 16).toHex()))
        }
        assertTrue("the record is a few kilobytes at most", record.size < 3000)
    }

    @Test
    fun turningThePhotoOffDeletesItAtOnce() {
        var document = documents.remember(DocumentOpening.from(withPhoto), "Mine", showName = false, showPhoto = true, photo = thumbnail)
        assertTrue(record().contains(String(thumbnail)))
        document = documents.showPhoto(document, false)
        assertNull(document.photo)
        assertFalse(document.showPhoto)
        assertFalse("the stored picture is gone", record().contains(String(thumbnail)))
        assertNull(documents.all().single().photo)
        assertFalse(documents.all().single().showPhoto)
    }

    @Test
    fun turningThePhotoOnLaterOnlyNotesTheWishAndTheNextReadOfThatDocumentFillsItIn() {
        var document = documents.remember(DocumentOpening.from(withoutPhoto), "Mine", showName = false)
        document = documents.showPhoto(document, true)
        assertTrue(document.photoPending)
        assertNull(document.photo)
        assertFalse(record().contains(String(thumbnail)))

        assertNull("a read that was not asked for the photo gives none", documents.seen(document, withoutPhoto, null).photo)
        assertTrue("another document does not take the picture", documents.seen(document, another, null, thumbnail).photoPending)
        assertEquals(0, documents.all().count { it.photo != null })

        document = documents.seen(document, withPhoto, null, thumbnail)
        assertArrayEquals(thumbnail, document.photo)
        assertFalse(document.photoPending)
        assertArrayEquals(thumbnail, documents.all().single().photo)

        val other = "ANOTHER-PICTURE".toByteArray()
        assertArrayEquals("a document that has its photo keeps it", thumbnail, documents.seen(document, withPhoto, null, other).photo)
    }

    @Test
    fun aPhotoThatCannotBeDecodedIsNotKeptAndTheWishStays() {
        val document = documents.remember(DocumentOpening.from(withPhoto), "Mine", showName = false, showPhoto = true, photo = null)
        assertTrue(document.showPhoto)
        assertNull(document.photo)
        assertTrue(document.photoPending)
        val seen = documents.seen(document, withPhoto, null, photo = null)
        assertNull(seen.photo)
        assertTrue(seen.photoPending)
    }

    @Test
    fun aReadThatFailedToGiveThePhotoLeavesTheWishPending() {
        var document = documents.remember(DocumentOpening.from(withoutPhoto), "Mine", showName = false, showPhoto = true)
        val failed = ChipData(withPhoto.com, withPhoto.sod, withPhoto.dg1, withPhoto.dg15, withPhoto.access, withPhoto.activeAuth, withPhoto.dg14, PhotoOutcome.Failed("the chip refused"))
        document = documents.seen(document, failed, null)
        assertTrue(document.photoPending)
    }

    @Test
    fun deletingTheDocumentOrEverythingDeletesThePhotoWithIt() {
        val first = documents.remember(DocumentOpening.from(withPhoto), "One", showName = false, showPhoto = true, photo = thumbnail)
        documents.remember(DocumentOpening.from(another), "Two", showName = false, showPhoto = true, photo = thumbnail)
        assertEquals(2, storage.records.size)
        assertTrue(storage.records.values.all { String(it, Charsets.ISO_8859_1).contains(String(thumbnail)) })

        documents.delete(first)
        assertEquals(1, storage.records.size)
        assertTrue(storage.records.values.none { String(it, Charsets.ISO_8859_1).contains("One") })

        documents.deleteAll()
        assertTrue(storage.records.isEmpty())
        assertEquals(0, documents.count)
    }

    @Test
    fun noRecordHoldsAPictureWhoseSwitchIsOff() {
        val document = documents.remember(DocumentOpening.from(withPhoto), "Mine", showName = false, showPhoto = true, photo = thumbnail)
        assertThrows(IllegalArgumentException::class.java) {
            RememberedDocument(
                document.id, "Mine", document.country, document.expiry, document.numberTail, showName = false, name = null,
                showPhoto = false, photo = thumbnail, salt = document.salt, privateNullifier = document.privateNullifier, fingerprint = document.fingerprint,
                keepChipKey = false, chipKey = null, answerWithoutChip = false, chipFiles = null,
            )
        }
        // A stored record whose switch byte is off while it still holds a picture is read without it. The switch is the third
        // byte from the end: the two after it say whether the document answers without its chip, and whether it has the files for it.
        val bytes = storage.records.getValue(document.id).copyOf().also { it[it.size - 3] = 0 }
        val read = RememberedDocument.decode("x", bytes)
        assertFalse(read.showPhoto)
        assertNull(read.photo)
        assertNull(document.copy(showPhoto = false).photo)
    }

    // The record's format.

    /** The record of the first list of documents, as version 0.1.0-rc.1 plus the list wrote it: format 1, with no switch for the photo. */
    private fun formatOne(document: RememberedDocument): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).apply {
            writeByte(1)
            writeUTF(document.nickname)
            writeUTF(document.country)
            writeUTF(document.expiry)
            writeUTF(document.numberTail)
            writeBoolean(document.showName)
            writeUTF(document.name.orEmpty())
            writeInt(0) // the photo, which that version never had
            write(fixed(document.salt)); write(fixed(document.privateNullifier)); write(document.fingerprint)
        }
        return out.toByteArray()
    }

    private fun fixed(value: java.math.BigInteger): ByteArray {
        val raw = value.toByteArray().dropWhile { it.toInt() == 0 }.toByteArray()
        return ByteArray(32 - raw.size) + raw
    }

    @Test
    fun aRecordOfTheFirstFormatOpensWithThePhotoOffAndIsWrittenInTheNewFormatWhenItIsSavedAgain() {
        val made = documents.remember(DocumentOpening.from(withPhoto), "Mine", showName = true)
        storage.records[made.id] = formatOne(made)

        val old = documents.all().single()
        assertEquals("Mine", old.nickname)
        assertEquals(made.name, old.name)
        assertFalse(old.showPhoto)
        assertNull(old.photo)
        assertEquals(made.opening(withPhoto).leaf, old.opening(withPhoto).leaf)

        documents.rename(old, "Renamed")
        assertEquals("saved again, it is in the new format", 4, storage.records.getValue(made.id)[0].toInt())
        assertEquals("Renamed", documents.all().single().nickname)
        assertFalse(documents.all().single().showPhoto)
    }

    /** The record the list wrote when it also kept the key that opens the chip: format 2, the key after the fingerprint and no switch for the photo. */
    private fun formatTwo(document: RememberedDocument, key: org.smartsocialcontracts.passportproof.core.chip.ChipAccessKey): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).apply {
            write(formatOne(document)) // version 1 up to the fingerprint
            writeBoolean(true) // the switch for the key
            writeBoolean(true) // there is a key
            write(key.mrzPassword); writeUTF(key.can.orEmpty())
        }
        return out.toByteArray().also { it[0] = 2 }
    }

    @Test
    fun aRecordOfTheSecondFormatKeepsItsKeyAndOpensWithThePhotoOffAndIsWrittenInTheNewestFormat() {
        val made = documents.remember(DocumentOpening.from(withPhoto), "Mine", showName = true)
        val key = ToolPassport.withPhoto("rsa_aa_jpeg").key
        storage.records[made.id] = formatTwo(made, key)

        val old = documents.all().single()
        assertEquals(key, old.chipKey)
        assertTrue(old.keepChipKey)
        assertFalse(old.showPhoto)
        assertNull(old.photo)

        val on = documents.showPhoto(old, true)
        assertEquals("the key is still there after the photo was turned on", key, documents.all().single().chipKey)
        assertEquals(4, storage.records.getValue(made.id)[0].toInt())
        assertTrue(on.photoPending)
    }

    @Test
    fun aFormatThisAppDoesNotKnowIsTreatedAsNotThere() {
        val made = documents.remember(DocumentOpening.from(withPhoto), "Mine", showName = false)
        val unknown = storage.records.getValue(made.id).copyOf().also { it[0] = 9 }
        assertThrows(IllegalArgumentException::class.java) { RememberedDocument.decode("x", unknown) }
        storage.records[made.id] = unknown
        assertEquals(0, documents.all().size)
        assertEquals("but it is still counted, so that delete all can remove it", 1, documents.count)
    }

    @Test
    fun aTruncatedOrPaddedRecordIsRefused() {
        val made = documents.remember(DocumentOpening.from(withPhoto), "Mine", showName = false, showPhoto = true, photo = thumbnail)
        val bytes = storage.records.getValue(made.id)
        assertThrows(IllegalArgumentException::class.java) { RememberedDocument.decode("x", bytes.copyOf(bytes.size - 1)) }
        assertThrows(IllegalArgumentException::class.java) { RememberedDocument.decode("x", bytes + byteArrayOf(0)) }
    }
}
