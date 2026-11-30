package org.smartsocialcontracts.passportproof.core.documents

import org.jmrtd.lds.icao.DG1File
import org.smartsocialcontracts.passportproof.core.chip.ChipAccessKey
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.flow.DocumentOpening
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.MessageDigest

/** What a list entry shows of a document, read from its DG1. Blank where DG1 cannot be read: the document still works. */
class DocumentFacts(val country: String, val expiry: String, val numberTail: String, val name: String) {
    companion object {
        private const val TAIL_LENGTH = 3

        fun of(dg1: ByteArray): DocumentFacts = try {
            val mrz = DG1File(ByteArrayInputStream(dg1)).mrzInfo
            DocumentFacts(
                country = mrz.issuingState.orEmpty().replace("<", ""),
                expiry = mrz.dateOfExpiry.orEmpty(),
                numberTail = mrz.documentNumber.orEmpty().replace("<", "").takeLast(TAIL_LENGTH),
                name = listOf(mrz.secondaryIdentifier, mrz.primaryIdentifier).joinToString(" ") { it.orEmpty().replace('<', ' ').trim() }.trim(),
            )
        } catch (e: IOException) {
            DocumentFacts("", "", "", "")
        } catch (e: RuntimeException) {
            DocumentFacts("", "", "", "")
        }
    }
}

/**
 * The two files of the chip that a request proof is made from: DG1, the machine readable zone (the name, the document
 * number, the dates), and DG15, the chip's public key, if the document has one. A remembered document keeps them only
 * while its "Answer without the chip" switch is on.
 */
class ChipFiles(val dg1: ByteArray, val dg15: ByteArray?)

/**
 * A document the user chose to remember (R1, as the maintainer decided on 29 Nov 2026). It holds what skips registering
 * the document again (the leaf salt and the private nullifier) and what the list shows: a nickname the user chose, the
 * issuing country, the expiry date and the last three characters of the document number. The holder's name is kept only
 * while [showName] is on, and the photo only while [showPhoto] is (the maintainer's decision of 29 Nov 2026). DG1 itself
 * is not kept: the chip is recognised by [fingerprint], a salted hash of its files.
 *
 * While [keepChipKey] is on (it is by default, the maintainer's wish of 29 Nov 2026) the record also keeps [chipKey],
 * what opens the chip, so that reading the document again asks for no typing and no camera. It is the key derived from
 * the number and the dates, not the fields themselves. A record made before this existed has none until a read with
 * typed details fills it in.
 *
 * While [answerWithoutChip] is on (it is off unless the user turns it on: the maintainer's decision of 29-30 Nov 2026)
 * the record keeps [chipFiles] too, so that the document can answer a request that does not need the chip's own proof
 * without being held to the phone. That is DG1 itself: the one case in which the name, the number and the date of birth
 * are on the phone. Turning the switch off deletes them at once.
 */
class RememberedDocument(
    val id: String,
    val nickname: String,
    /** The issuing state as the document prints it: three letters, or fewer for a few states. */
    val country: String,
    /** YYMMDD, as in the machine readable zone. */
    val expiry: String,
    val numberTail: String,
    val showName: Boolean,
    /** Null unless [showName] is on and the chip was read since it was turned on. */
    val name: String?,
    /** Whether the user wants the photo shown. Turned on, the photo is read the next time the chip is read for this document. */
    val showPhoto: Boolean,
    /** A small JPEG of the holder's face (core/photo/Thumbnail). Null unless [showPhoto] is on and the chip was read since. */
    val photo: ByteArray?,
    val salt: BigInteger,
    val privateNullifier: BigInteger,
    val fingerprint: ByteArray,
    val keepChipKey: Boolean,
    /** Null while [keepChipKey] is off, and until the chip was read with typed details after it was turned on. */
    val chipKey: ChipAccessKey?,
    /** Whether the user wants this document to answer, without its chip, the requests that do not need the chip's own proof. */
    val answerWithoutChip: Boolean,
    /** Null while [answerWithoutChip] is off, and until the chip was read after it was turned on. */
    val chipFiles: ChipFiles?,
) {
    init {
        // The switch is what allows the picture: no record can hold one without it.
        require(photo == null || showPhoto) { "A photo without its switch" }
        require(keepChipKey || chipKey == null) { "A chip key is kept only while the user wants it kept" }
        require(answerWithoutChip || chipFiles == null) { "The chip's files are kept only while the user wants answers without the chip" }
    }

    /** True if this is the document that was just read. */
    fun isFor(chip: ChipData): Boolean = fingerprint.contentEquals(fingerprintOf(salt, chip.dg1, chip.dg15))

    /** The opening of the document's leaf, with the chip's own files in the place of the ones that are not kept. */
    fun opening(chip: ChipData): DocumentOpening {
        require(isFor(chip)) { "Another document than the remembered one" }
        return DocumentOpening(salt, chip.dg1, privateNullifier, chip.dg15)
    }

    /**
     * The opening of the document's leaf made from what is kept, with no chip at hand: null unless the user turned
     * [answerWithoutChip] on and the chip was read since. It answers only a request that does not need the chip's own
     * proof, and only while the document is registered: nothing a registration is made from is kept.
     */
    fun keptOpening(): DocumentOpening? = chipFiles?.let { DocumentOpening(salt, it.dg1, privateNullifier, it.dg15) }

    /** The user wants the photo and has none yet: the next read of the chip for this document should ask for it. */
    val photoPending get() = showPhoto && photo == null

    fun copy(
        nickname: String = this.nickname,
        showName: Boolean = this.showName,
        name: String? = this.name,
        showPhoto: Boolean = this.showPhoto,
        photo: ByteArray? = this.photo,
        keepChipKey: Boolean = this.keepChipKey,
        chipKey: ChipAccessKey? = this.chipKey,
        answerWithoutChip: Boolean = this.answerWithoutChip,
        chipFiles: ChipFiles? = this.chipFiles,
    ) = RememberedDocument(
        id, nickname, country, expiry, numberTail, showName, name, showPhoto, photo.takeIf { showPhoto }, salt, privateNullifier, fingerprint, keepChipKey, chipKey,
        answerWithoutChip, chipFiles,
    )

    fun encode(): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).apply {
            writeByte(FORMAT_VERSION)
            writeUTF(nickname)
            writeUTF(country)
            writeUTF(expiry)
            writeUTF(numberTail)
            writeBoolean(showName)
            writeUTF(name.orEmpty())
            writeInt(photo?.size ?: 0); photo?.let { write(it) }
            write(fixed(salt)); write(fixed(privateNullifier)); write(fingerprint)
            writeBoolean(keepChipKey)
            writeBoolean(chipKey != null)
            chipKey?.let { write(it.mrzPassword); writeUTF(it.can.orEmpty()) }
            writeBoolean(showPhoto)
            writeBoolean(answerWithoutChip)
            writeBoolean(chipFiles != null)
            chipFiles?.let { files ->
                writeShort(files.dg1.size); write(files.dg1)
                writeShort(files.dg15?.size ?: 0); files.dg15?.let { write(it) }
            }
        }
        return out.toByteArray()
    }

    companion object {
        /**
         * 1: the first list of documents; its photo field was always empty. 2: adds the chip key, after the fingerprint
         * (a record of version 1 reads as "keep the key, none known yet"). 3: adds [showPhoto] at the very end (a record of
         * version 1 or 2 reads as one whose photo is off). 4: adds [answerWithoutChip] and, if they are kept, the chip's
         * files, after that (a record of an earlier version reads as one that does not answer without its chip). A record
         * is written in the newest version when it is saved.
         */
        private const val FORMAT_VERSION = 4
        private const val FIRST_FORMAT_VERSION = 1
        private const val PHOTO_FORMAT_VERSION = 3
        private const val CHIP_FILES_FORMAT_VERSION = 4
        private const val WORD = 32

        fun of(
            id: String,
            opening: DocumentOpening,
            nickname: String,
            showName: Boolean,
            keepChipKey: Boolean,
            chipKey: ChipAccessKey?,
            showPhoto: Boolean = false,
            photo: ByteArray? = null,
            answerWithoutChip: Boolean = false,
        ): RememberedDocument {
            val facts = DocumentFacts.of(opening.dg1)
            return RememberedDocument(
                id, nickname, facts.country, facts.expiry, facts.numberTail, showName, facts.name.takeIf { showName }, showPhoto, photo.takeIf { showPhoto },
                opening.salt, opening.privateNullifier, fingerprintOf(opening.salt, opening.dg1, opening.dg15), keepChipKey, chipKey.takeIf { keepChipKey },
                answerWithoutChip, ChipFiles(opening.dg1, opening.dg15).takeIf { answerWithoutChip },
            )
        }

        /** Throws [IllegalArgumentException] for bytes that are not a record of a version this app knows. */
        fun decode(id: String, bytes: ByteArray): RememberedDocument = try {
            val input = DataInputStream(ByteArrayInputStream(bytes))
            val version = input.readUnsignedByte()
            require(version in FIRST_FORMAT_VERSION..FORMAT_VERSION) { "Unknown document format" }
            val nickname = input.readUTF()
            val country = input.readUTF()
            val expiry = input.readUTF()
            val numberTail = input.readUTF()
            val showName = input.readBoolean()
            val name = input.readUTF().ifEmpty { null }
            val photoSize = input.readInt().also { require(it in 0..bytes.size) { "Bad photo length" } }
            val photo = if (photoSize == 0) null else ByteArray(photoSize).also(input::readFully)
            val salt = BigInteger(1, ByteArray(WORD).also(input::readFully))
            val nullifier = BigInteger(1, ByteArray(WORD).also(input::readFully))
            val fingerprint = ByteArray(WORD).also(input::readFully)
            val keepChipKey = version == FIRST_FORMAT_VERSION || input.readBoolean()
            val chipKey = if (version != FIRST_FORMAT_VERSION && input.readBoolean()) {
                ChipAccessKey(ByteArray(ChipAccessKey.PASSWORD_SIZE).also(input::readFully), input.readUTF().ifEmpty { null })
            } else {
                null
            }
            val showPhoto = version >= PHOTO_FORMAT_VERSION && input.readBoolean()
            val answerWithoutChip = version >= CHIP_FILES_FORMAT_VERSION && input.readBoolean()
            val chipFiles = if (version >= CHIP_FILES_FORMAT_VERSION && input.readBoolean()) {
                val dg1 = ByteArray(input.readUnsignedShort()).also(input::readFully)
                ChipFiles(dg1, ByteArray(input.readUnsignedShort()).also(input::readFully).takeIf { it.isNotEmpty() })
            } else {
                null
            }
            require(input.available() == 0) { "Trailing bytes after the document" }
            RememberedDocument(
                id, nickname, country, expiry, numberTail, showName, name, showPhoto, photo.takeIf { showPhoto }, salt, nullifier, fingerprint, keepChipKey, chipKey,
                answerWithoutChip, chipFiles,
            )
        } catch (e: IOException) {
            throw IllegalArgumentException("Truncated document", e)
        }

        /**
         * SHA-256 over the record's salt, then DG1 and DG15, each with its length in front: recognises a chip without
         * keeping what it says. The salt is random and secret, so the hash cannot be tested against guessed passport
         * data, and two records of one document do not show that they are the same.
         */
        private fun fingerprintOf(salt: BigInteger, dg1: ByteArray, dg15: ByteArray?): ByteArray {
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update(fixed(salt))
            for (file in listOf(dg1, dg15 ?: ByteArray(0))) {
                digest.update(ByteBuffer.allocate(4).putInt(file.size).array())
                digest.update(file)
            }
            return digest.digest()
        }

        private fun fixed(value: BigInteger): ByteArray {
            val raw = value.toByteArray().dropWhile { it.toInt() == 0 }.toByteArray()
            return ByteArray(WORD - raw.size) + raw
        }
    }
}
