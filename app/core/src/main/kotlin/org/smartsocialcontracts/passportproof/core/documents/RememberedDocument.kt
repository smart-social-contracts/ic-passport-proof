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
 * A document the user chose to remember (R1, as the maintainer decided on 29 Nov 2026). It holds what skips registering
 * the document again (the leaf salt and the private nullifier) and what the list shows: a nickname the user chose, the
 * issuing country, the expiry date and the last three characters of the document number. The holder's name is kept only
 * while [showName] is on. DG1 itself is not kept: the chip is recognised by [fingerprint], a salted hash of its files.
 *
 * While [keepChipKey] is on (it is by default, the maintainer's wish of 29 Nov 2026) the record also keeps [chipKey],
 * what opens the chip, so that reading the document again asks for no typing and no camera. It is the key derived from
 * the number and the dates, not the fields themselves. A record made before this existed has none until a read with
 * typed details fills it in.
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
    /** The holder's photo. Always null in this version: reading DG2 comes with a later change (R9). */
    val photo: ByteArray?,
    val salt: BigInteger,
    val privateNullifier: BigInteger,
    val fingerprint: ByteArray,
    val keepChipKey: Boolean,
    /** Null while [keepChipKey] is off, and until the chip was read with typed details after it was turned on. */
    val chipKey: ChipAccessKey?,
) {
    init {
        require(keepChipKey || chipKey == null) { "A chip key is kept only while the user wants it kept" }
    }

    /** True if this is the document that was just read. */
    fun isFor(chip: ChipData): Boolean = fingerprint.contentEquals(fingerprintOf(salt, chip.dg1, chip.dg15))

    /** The opening of the document's leaf, with the chip's own files in the place of the ones that are not kept. */
    fun opening(chip: ChipData): DocumentOpening {
        require(isFor(chip)) { "Another document than the remembered one" }
        return DocumentOpening(salt, chip.dg1, privateNullifier, chip.dg15)
    }

    fun copy(
        nickname: String = this.nickname,
        showName: Boolean = this.showName,
        name: String? = this.name,
        keepChipKey: Boolean = this.keepChipKey,
        chipKey: ChipAccessKey? = this.chipKey,
    ) = RememberedDocument(id, nickname, country, expiry, numberTail, showName, name, photo, salt, privateNullifier, fingerprint, keepChipKey, chipKey)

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
        }
        return out.toByteArray()
    }

    companion object {
        /** Version 2 added the chip key. A record of version 1 reads as "keep the key, none known yet". */
        private const val FORMAT_VERSION = 2
        private const val FIRST_FORMAT_VERSION = 1
        private const val WORD = 32

        fun of(id: String, opening: DocumentOpening, nickname: String, showName: Boolean, keepChipKey: Boolean, chipKey: ChipAccessKey?): RememberedDocument {
            val facts = DocumentFacts.of(opening.dg1)
            return RememberedDocument(
                id, nickname, facts.country, facts.expiry, facts.numberTail, showName, facts.name.takeIf { showName }, photo = null,
                opening.salt, opening.privateNullifier, fingerprintOf(opening.salt, opening.dg1, opening.dg15), keepChipKey, chipKey.takeIf { keepChipKey },
            )
        }

        /** Throws [IllegalArgumentException] for bytes that are not a record of this version. */
        fun decode(id: String, bytes: ByteArray): RememberedDocument = try {
            val input = DataInputStream(ByteArrayInputStream(bytes))
            val version = input.readUnsignedByte()
            require(version == FIRST_FORMAT_VERSION || version == FORMAT_VERSION) { "Unknown document format" }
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
            require(input.available() == 0) { "Trailing bytes after the document" }
            RememberedDocument(id, nickname, country, expiry, numberTail, showName, name, photo, salt, nullifier, fingerprint, keepChipKey, chipKey)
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
