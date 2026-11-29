package org.smartsocialcontracts.passportproof.core.documents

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

/** The user's list of remembered documents. Nothing gets into it unless the user asks ([remember]). */
class Documents(private val storage: DocumentStorage, private val clock: () -> Long = System::currentTimeMillis, private val random: SecureRandom = SecureRandom()) {
    /** How many documents are remembered. Needs no authentication: the list's size is not secret from the phone's holder. */
    val count get() = storage.ids().size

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

    /** Remembers the document behind [opening] under [nickname]. The holder's name is kept only if [showName] is on. */
    fun remember(opening: DocumentOpening, nickname: String, showName: Boolean): RememberedDocument =
        RememberedDocument.of(newId(), opening, nickname, showName).also(::save)

    fun rename(document: RememberedDocument, nickname: String): RememberedDocument = document.copy(nickname = nickname).also(::save)

    /**
     * Turning the name off deletes it. Turning it on only notes the wish: DG1 is not kept, so the name appears the next
     * time the document is read ([seen]).
     */
    fun showName(document: RememberedDocument, show: Boolean): RememberedDocument =
        document.copy(showName = show, name = document.name.takeIf { show }).also(::save)

    /** The document was just read: the moment to fill in a name the user asked to see. */
    fun seen(document: RememberedDocument, chip: ChipData): RememberedDocument {
        if (!document.showName || document.name != null || !document.isFor(chip)) return document
        return document.copy(name = DocumentFacts.of(chip.dg1).name).also(::save)
    }

    fun delete(document: RememberedDocument) = storage.delete(document.id)

    fun deleteAll() = storage.deleteAll()

    private fun save(document: RememberedDocument) = storage.write(document.id, document.encode())

    /** Sorts by the time of remembering; the random part keeps two of the same millisecond apart. */
    private fun newId() = String.format(Locale.ROOT, "%013d-%08x", clock(), random.nextInt())
}
