package org.smartsocialcontracts.passportproof.core.photo

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.chip.ChipChecks
import org.smartsocialcontracts.passportproof.core.chip.ChipProblem
import org.smartsocialcontracts.passportproof.core.chip.PhotoOutcome
import org.smartsocialcontracts.passportproof.core.chip.ReplayChipReader
import org.smartsocialcontracts.passportproof.core.chip.ToolPassport
import org.smartsocialcontracts.passportproof.core.flow.NoirWitnessBuilder
import org.smartsocialcontracts.passportproof.core.flow.TechnicalDetails
import org.smartsocialcontracts.passportproof.core.flow.WitnessFixturesTest
import org.smartsocialcontracts.passportproof.core.flow.DocumentOpening
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport
import org.smartsocialcontracts.passportproof.core.ic.toHex
import java.io.ByteArrayInputStream
import java.io.File
import java.util.Random
import javax.imageio.ImageIO

/**
 * The photo (R9): finding the face picture in the DG2 of the synthetic documents of tools/synthetic-passport/documents-photo
 * (JPEG, JPEG 2000 as a JP2 file, as a bare codestream, and in grey; a made-up face, not a person), the size it is kept at,
 * the hash check against the SOD, and that none of it reaches what is sent or copied.
 */
class PhotoTest {
    private val faces = File(WitnessTestSupport.root, "tools/synthetic-passport/faces")

    private fun face(name: String) = File(faces, name).readBytes()

    private val documents = mapOf(
        "rsa_aa_jpeg" to ("face.jpg" to FaceImageFormat.JPEG),
        "rsa_aa_jp2" to ("face.jp2" to FaceImageFormat.JPEG2000),
        "ecdsa_noaa_j2k" to ("face.j2k" to FaceImageFormat.JPEG2000),
        "ecdsa_noaa_grey" to ("face-grey.jp2" to FaceImageFormat.JPEG2000),
    )

    private fun chipWithPhoto(name: String) = ToolPassport.withPhoto(name).let { ReplayChipReader(it).read(it.key, null, withPhoto = true) {} }

    // Finding the picture.

    @Test
    fun theFacePictureIsFoundInTheDg2OfEveryDocumentAndIsTheFileItWasMadeFrom() {
        for ((name, expected) in documents) {
            val found = FaceImage.of(ToolPassport.withPhoto(name).dg2)
            assertNotNull(name, found)
            assertEquals(name, expected.second, found!!.format)
            assertArrayEquals("$name: the picture, byte for byte", face(expected.first), found.bytes)
        }
    }

    @Test
    fun theJpegIsAJpegTheJavaPlatformCanDecode() {
        val found = FaceImage.of(ToolPassport.withPhoto("rsa_aa_jpeg").dg2)!!
        val image = ImageIO.read(ByteArrayInputStream(found.bytes))
        assertEquals(413, image.width)
        assertEquals(531, image.height)
    }

    @Test
    fun aDg2WithoutAPictureHoldsNone() {
        // The synthetic documents of tools/synthetic-passport/documents have a placeholder DG2, as a chip with no face has.
        assertNull(FaceImage.of(ToolPassport.rsaAa().dg2))
        assertNull(FaceImage.of(ToolPassport.noAa().dg2))
        assertNull(FaceImage.of(ByteArray(0)))
    }

    @Test
    fun aPictureOfAnotherFormatIsNotTaken() {
        val png = face("face.png")
        val dg2 = ToolPassport.withPhoto("rsa_aa_jpeg").dg2
        val start = indexOf(dg2, face("face.jpg"))
        assertTrue(start > 0)
        // Same container, the picture replaced by a PNG of the same length: no JPEG or JPEG 2000 signature is left in it.
        val replaced = dg2.copyOf()
        png.copyInto(replaced, start)
        replaced.fill(0, start + png.size, start + face("face.jpg").size)
        assertNull(FaceImage.of(replaced))
    }

    @Test
    fun aSignatureOutsideTheDataBlockIsNotAPicture() {
        // A JPEG signature in a place that is not the biometric data block (here a tag the app does not look in) is ignored.
        val outside = byteArrayOf(0x75, 0x08, 0x5F, 0x01, 0x05, 0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte())
        assertNull(FaceImage.of(outside))
    }

    @Test
    fun damagedAndInventedFilesNeverThrow() {
        val random = Random(11)
        val originals = documents.keys.map { ToolPassport.withPhoto(it).dg2 }
        repeat(600) { round ->
            val original = originals[round % originals.size]
            val file = when (round % 3) {
                0 -> original.copyOf(random.nextInt(original.size))
                1 -> original.copyOf().also { repeat(1 + random.nextInt(6)) { _ -> it[random.nextInt(it.size)] = random.nextInt(256).toByte() } }
                else -> ByteArray(random.nextInt(300)).also(random::nextBytes)
            }
            FaceImage.of(file) // the result does not matter, only that it comes
        }
    }

    private fun indexOf(data: ByteArray, part: ByteArray): Int = (0..data.size - part.size).firstOrNull { at -> part.indices.all { data[at + it] == part[it] } } ?: -1

    // The size it is kept at.

    @Test
    fun fitNeverEnlargesAndStaysInTheBox() {
        val random = Random(5)
        repeat(2000) {
            val width = 1 + random.nextInt(4000)
            val height = 1 + random.nextInt(4000)
            val (w, h) = Thumbnail.fit(width, height)
            assertTrue("$width x $height gave $w x $h", w in 1..minOf(width, Thumbnail.MAX_WIDTH) && h in 1..minOf(height, Thumbnail.MAX_HEIGHT))
            // The shape is kept to within a pixel of rounding (a sliver of one pixel cannot keep it).
            if (minOf(width, height) >= 50) assertEquals(1.0, (w.toDouble() / h) / (width.toDouble() / height), 1.0 / minOf(w, h))
            // And the picture is as large as the box allows in one direction, unless it is smaller than the box.
            assertTrue(w == Thumbnail.MAX_WIDTH || h == Thumbnail.MAX_HEIGHT || (w == width && h == height))
        }
    }

    @Test
    fun thePictureOfAPassportIsKeptAtMost144By192() {
        assertEquals(144 to 185, Thumbnail.fit(413, 531))
        assertEquals(144 to 192, Thumbnail.fit(300, 400))
        assertEquals(100 to 100, Thumbnail.fit(100, 100))
    }

    @Test
    fun theDecoderMayHalveThePictureAsLongAsItStaysAtLeastAsLargeAsKept() {
        assertEquals(1, Thumbnail.sampleSize(144, 192))
        assertEquals("a passport's 413 x 531 can be halved: 207 x 266 is still larger than 144 x 185", 2, Thumbnail.sampleSize(413, 531))
        assertEquals(1, Thumbnail.sampleSize(287, 383))
        assertEquals(4, Thumbnail.sampleSize(600, 800))
        assertEquals(8, Thumbnail.sampleSize(1200, 1600))
        val random = Random(9)
        repeat(2000) {
            val width = 1 + random.nextInt(5000)
            val height = 1 + random.nextInt(5000)
            val sample = Thumbnail.sampleSize(width, height)
            val (w, h) = Thumbnail.fit(width, height)
            val halvedWidth = (width + sample - 1) / sample
            val halvedHeight = (height + sample - 1) / sample
            assertTrue("$width x $height by $sample is $halvedWidth x $halvedHeight, needs $w x $h", halvedWidth >= w - 1 && halvedHeight >= h - 1)
            // One more halving would be too far.
            if (width > Thumbnail.MAX_WIDTH || height > Thumbnail.MAX_HEIGHT) {
                assertTrue(width / (sample * 2) < Thumbnail.MAX_WIDTH || height / (sample * 2) < Thumbnail.MAX_HEIGHT)
            }
        }
    }

    // The check against the SOD.

    @Test
    fun thePhotoIsCheckedAgainstTheHashInTheSodLikeTheOtherFiles() {
        for (name in documents.keys) {
            val chip = chipWithPhoto(name)
            assertEquals("$name: " + ChipChecks.problems(chip), emptyList<ChipProblem>(), ChipChecks.problems(chip))
            val dg2 = (chip.photo as PhotoOutcome.Read).dg2.copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 1).toByte() }
            val tampered = rebuilt(chip, PhotoOutcome.Read(dg2))
            assertEquals(name, listOf(ChipProblem.PHOTO_MISMATCH), ChipChecks.problems(tampered))
        }
    }

    @Test
    fun aPhotoThatWasNotAskedForIsNotChecked() {
        val passport = ToolPassport.withPhoto("rsa_aa_jp2")
        val chip = ReplayChipReader(passport).read(passport.key, null) {}
        assertEquals(PhotoOutcome.NotAsked, chip.photo)
        assertEquals(emptyList<ChipProblem>(), ChipChecks.problems(chip))
    }

    @Test
    fun aPhotoFileThatTheSodDoesNotListIsAMismatch() {
        // The document without a face lists a hash of its placeholder; a picture that is not that file does not match.
        val passport = ToolPassport.rsaAa()
        val chip = ReplayChipReader(passport).read(passport.key, null) {}
        val other = ToolPassport.withPhoto("rsa_aa_jp2").dg2
        assertEquals(listOf(ChipProblem.PHOTO_MISMATCH), ChipChecks.problems(rebuilt(chip, PhotoOutcome.Read(other))))
    }

    private fun rebuilt(chip: org.smartsocialcontracts.passportproof.core.chip.ChipData, photo: PhotoOutcome) = org.smartsocialcontracts.passportproof.core.chip.ChipData(
        chip.com, chip.sod, chip.dg1, chip.dg15, chip.access, chip.activeAuth, chip.dg14, photo,
    )

    // The one way to the decoder.

    private class CountingMaker(private val result: ByteArray?) : PhotoMaker {
        var calls = 0
        override fun thumbnail(dg2: ByteArray): ByteArray? { calls++; return result }
    }

    @Test
    fun theDecoderIsHandedAFileOnlyAfterItWasCheckedAgainstTheSod() {
        val made = byteArrayOf(1, 2, 3)
        val maker = CountingMaker(made)
        val photos = FacePhotos(maker)
        for (name in documents.keys) assertArrayEquals(name, made, photos.thumbnail(chipWithPhoto(name)))
        assertEquals(documents.size, maker.calls)

        maker.calls = 0
        val chip = chipWithPhoto("rsa_aa_jpeg")
        val dg2 = (chip.photo as PhotoOutcome.Read).dg2
        val flipped = dg2.copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 1).toByte() }
        assertNull("a bit flipped", photos.thumbnail(rebuilt(chip, PhotoOutcome.Read(flipped))))
        assertNull("a DG2 of another document", photos.thumbnail(rebuilt(chip, PhotoOutcome.Read(ToolPassport.withPhoto("rsa_aa_jp2").dg2))))
        assertNull("none asked for", photos.thumbnail(rebuilt(chip, PhotoOutcome.NotAsked)))
        assertNull("the chip refused", photos.thumbnail(rebuilt(chip, PhotoOutcome.Failed("refused"))))
        assertEquals("the decoder was never started", 0, maker.calls)
    }

    @Test
    fun aPictureThatCannotBeDecodedGivesNone() {
        assertNull(FacePhotos(CountingMaker(null)).thumbnail(chipWithPhoto("rsa_aa_jp2")))
    }

    @Test
    fun theChipThatGoesOnToTheProofHasNoPhoto() {
        val chip = chipWithPhoto("rsa_aa_jp2")
        assertTrue(chip.photo is PhotoOutcome.Read)
        val clean = chip.withoutPhoto()
        assertEquals(PhotoOutcome.NotAsked, clean.photo)
        assertArrayEquals(chip.sod, clean.sod)
        assertArrayEquals(chip.dg1, clean.dg1)
        assertArrayEquals(chip.dg15, clean.dg15)
        assertEquals(emptyList<ChipProblem>(), ChipChecks.problems(clean))
    }

    // Where it must not go.

    @Test
    fun theTechnicalDetailsNeverHoldAnythingOfThePhoto() {
        for ((name, expected) in documents) {
            val chip = chipWithPhoto(name)
            val text = TechnicalDetails.of(chip, "0.1.0-rc.1")
            val picture = face(expected.first)
            val dg2 = (chip.photo as PhotoOutcome.Read).dg2
            for (source in listOf(picture, dg2)) {
                for (start in listOf(0, 40, 400, 4000)) {
                    val piece = source.copyOfRange(start, start + 12)
                    assertTrue("$name: hex of the picture in the details", !text.contains(piece.toHex(), ignoreCase = true))
                    assertTrue("$name: decimal of the picture in the details", !text.contains(piece.joinToString(",") { (it.toInt() and 0xFF).toString() }))
                }
            }
            assertTrue("$name: the details are the same with or without the photo", text == TechnicalDetails.of(withoutPhoto(chip), "0.1.0-rc.1"))
        }
    }

    private fun withoutPhoto(chip: org.smartsocialcontracts.passportproof.core.chip.ChipData) = rebuilt(chip, PhotoOutcome.NotAsked)

    @Test
    fun noProofInputHoldsAnythingOfThePhoto() {
        // The circuits' inputs are built from the files the proof needs; the photo's file is not one of them. Whatever the
        // builder is handed, none of the picture is in what it makes, as numbers (the format of the inputs) or as hex.
        val anchors = WitnessFixturesTest().anchorsForTests()
        val chip = chipWithPhoto("rsa_aa_jp2")
        val opening = DocumentOpening.from(chip)
        val builder = NoirWitnessBuilder()
        val dg2 = (chip.photo as PhotoOutcome.Read).dg2
        val calls = builder.registration(chip, opening, anchors)
        assertTrue(calls.isNotEmpty())
        for (call in calls) {
            for (start in listOf(0, 100, 1000, 10000, 30000)) {
                val piece = dg2.copyOfRange(start, start + 12)
                assertTrue(!call.inputsJson.contains(piece.joinToString(",") { (it.toInt() and 0xFF).toString() }))
                assertTrue(!call.inputsJson.contains(piece.toHex(), ignoreCase = true))
            }
        }
    }
}
