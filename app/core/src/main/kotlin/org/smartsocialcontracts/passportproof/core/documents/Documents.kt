package org.smartsocialcontracts.passportproof.core.documents

import org.smartsocialcontracts.passportproof.core.chip.ChipAccessKey
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.flow.DocumentOpening
import java.security.SecureRandom
import java.util.Locale

/**
 * Where remembered documents are kept: one record per document. On the phone each record is a file encrypted under an
 * Android Keystore key that works only after the user proved who they are to the device, so [read] and [write] can
 * throw when that has not happened; [ids], [delete] and [deleteAll] never need it.
 */
interface DocumentStorage {
    /** In the order the documents were remembered. */
    fun ids(): List<String>

    /** Null for a record that is gone or can no longer be opened. */
    fun read(id: String): ByteArray?
    fun write(id: String, record: ByteArray)
    fun delete(id: String)

    /** Deletes every record and the key that protects them, so that nothing remains. */
    fun deleteAll()
}

/**
 * The one document version 0.1.0-rc.1 could remember: a single opening with DG1 in it, sealed under a key that asked
 * for nothing. The list takes it over the first time it is unlocked; where it cannot, the document is deleted.
 */
interface FirstVersionDocument {
    fun exists(): Boolean

    /** Null if it can no longer be opened. */
    fun read(): DocumentOpening?

    /** Deletes it and the key that sealed it. */
    fun delete()
}

/** The user's list of remembered documents. Nothing gets into it unless the user asks ([remember]). */
class Documents(
    private val storage: DocumentStorage,
    private val firstVersion: FirstVersionDocument,
    private val clock: () -> Long = System::currentTimeMillis,
    private val random: SecureRandom = SecureRandom(),
) {
    /**
     * How many documents are kept, counting records that can no longer be opened and the one a first version of the app
     * may have left: whatever "delete all" would remove. Needs no authentication.
     */
    val count get() = storage.ids().size + if (firstVersion.exists()) 1 else 0

    /**
     * Moves the document version 0.1.0-rc.1 kept into the list, without a nickname, the holder's name or a chip key (the
     * next read with typed details fills that in), and deletes the old file. Writing to the list needs the screen lock, so this is for the moment the list was unlocked.
     * If the old file cannot be opened any more there is nothing to move, and it goes as well.
     */
    fun moveFirstVersion() {
        if (!firstVersion.exists()) return
        firstVersion.read()?.let { remember(it, nickname = "", showName = false) }
        firstVersion.delete()
    }

    /**
     * Deletes the document version 0.1.0-rc.1 kept, for a phone on which the list cannot be used (it has no screen
     * lock): that file holds DG1 under a key that asks for nothing, and there is nowhere better to move it. True if
     * there was one.
     */
    fun dropFirstVersion(): Boolean {
        if (!firstVersion.exists()) return false
        firstVersion.delete()
        return true
    }

    fun all(): List<RememberedDocument> = storage.ids().mapNotNull { id ->
        storage.read(id)?.let { record ->
            try {
                RememberedDocument.decode(id, record)
            } catch (e: IllegalArgumentException) {
                null // a record of a version this app does not know is treated as not there
            }
        }
    }

    /** The remembered document that is the one just read, if any. */
    fun find(chip: ChipData): RememberedDocument? = all().firstOrNull { it.isFor(chip) }

    /**
     * Remembers the document behind [opening] under [nickname]. The holder's name is kept only if [showName] is on, and
     * [readWith], the key that just opened the chip, only if [keepChipKey] is. A document remembered without a key to
     * keep gets one from the next read with typed details ([seen]). The photo, the small picture `FacePhotos` made from the
     * chip's DG2, is kept only if [showPhoto] is on. DG1 and DG15, from which the document can answer without its chip, are
     * kept only if [answerWithoutChip] is on, which it is not unless the user says so.
     */
    fun remember(
        opening: DocumentOpening,
        nickname: String,
        showName: Boolean,
        readWith: ChipAccessKey? = null,
        keepChipKey: Boolean = true,
        showPhoto: Boolean = false,
        photo: ByteArray? = null,
        answerWithoutChip: Boolean = false,
    ): RememberedDocument = RememberedDocument.of(newId(), opening, nickname, showName, keepChipKey, readWith, showPhoto, photo, answerWithoutChip).also(::save)

    fun rename(document: RememberedDocument, nickname: String): RememberedDocument = document.copy(nickname = nickname).also(::save)

    /**
     * Turning the name off deletes it. Turning it on only notes the wish: DG1 is not kept, so the name appears the next
     * time the document is read ([seen]).
     */
    fun showName(document: RememberedDocument, show: Boolean): RememberedDocument =
        document.copy(showName = show, name = document.name.takeIf { show }).also(::save)

    /**
     * Turning the key off deletes it at once. Turning it on only notes the wish: the key appears the next time the chip
     * is read with typed details ([seen]).
     */
    fun keepChipKey(document: RememberedDocument, keep: Boolean): RememberedDocument =
        document.copy(keepChipKey = keep, chipKey = document.chipKey.takeIf { keep }).also(::save)

    /** Turning the photo off deletes it at once. Turning it on only notes the wish: the photo is read from the chip next time ([seen]). */
    fun showPhoto(document: RememberedDocument, show: Boolean): RememberedDocument =
        document.copy(showPhoto = show, photo = document.photo.takeIf { show }).also(::save)

    /**
     * Turning it off deletes the chip's files (DG1, DG15) at once. Turning it on only notes the wish: the files are not on
     * the phone, so they are kept from the next time the chip is read ([seen]).
     */
    fun answerWithoutChip(document: RememberedDocument, answer: Boolean): RememberedDocument =
        document.copy(answerWithoutChip = answer, chipFiles = document.chipFiles.takeIf { answer }).also(::save)

    /**
     * The document was just read with [readWith]: the moment to fill in a name the user asked to see, the key the user
     * asked to keep, the photo the user asked to see and the files the user asked to answer from. Only what changed is
     * written, so a read with the key that is stored needs no writing. [photo] is the small picture made from the DG2 of
     * this read, if it was asked for; it is kept only if this is the document, its switch is on and it has none yet.
     */
    fun seen(document: RememberedDocument, chip: ChipData, readWith: ChipAccessKey?, photo: ByteArray? = null): RememberedDocument {
        if (!document.isFor(chip)) return document
        val named = if (document.showName && document.name == null) document.copy(name = DocumentFacts.of(chip.dg1).name) else document
        val keyed = if (named.keepChipKey && readWith != null && named.chipKey != readWith) named.copy(chipKey = readWith) else named
        val pictured = if (keyed.photoPending && photo != null) keyed.copy(photo = photo) else keyed
        val filed = if (pictured.answerWithoutChip && pictured.chipFiles == null) pictured.copy(chipFiles = ChipFiles(chip.dg1, chip.dg15)) else pictured
        return if (filed === document) document else filed.also(::save)
    }

    fun delete(document: RememberedDocument) = storage.delete(document.id)

    /** Deletes everything [count] counts: the records, their key, and what a first version left. */
    fun deleteAll() {
        storage.deleteAll()
        firstVersion.delete()
    }

    private fun save(document: RememberedDocument) = storage.write(document.id, document.encode())

    /** Sorts by the time of remembering; the random part keeps two of the same millisecond apart. */
    private fun newId() = String.format(Locale.ROOT, "%013d-%08x", clock(), random.nextInt())
}
