package org.smartsocialcontracts.passportproof.store

import android.content.Context
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import org.smartsocialcontracts.passportproof.core.documents.DocumentStorage
import org.smartsocialcontracts.passportproof.core.flow.DocumentOpening
import java.io.File
import java.security.GeneralSecurityException

/**
 * The remembered documents on the phone (R1): one file per document in a folder the system does not back up, each
 * sealed with a Keystore key that works only shortly after the user proved who they are to the phone. Reading and
 * writing therefore throw [UserNotAuthenticatedException] until the app has asked ([DeviceAuth]); counting and
 * deleting never need it. If the phone's screen lock was removed the key is gone for good, and the files with it.
 */
class DocumentFiles(context: Context) : DocumentStorage {
    private val folder = File(context.filesDir, "documents")
    private val key = KeystoreKey("ipp-documents-v1", unlockedForSeconds = UNLOCKED_SECONDS)

    override fun ids(): List<String> = folder.list().orEmpty().sorted()

    override fun read(id: String): ByteArray? {
        val file = File(folder, id).takeIf { it.isFile } ?: return null
        return try {
            key.open(file.readBytes())
        } catch (e: UserNotAuthenticatedException) {
            throw e
        } catch (e: KeyPermanentlyInvalidatedException) {
            deleteAll()
            null
        } catch (e: GeneralSecurityException) {
            null
        }
    }

    override fun write(id: String, record: ByteArray) {
        folder.mkdirs()
        File(folder, id).writeBytes(key.seal(record))
    }

    override fun delete(id: String) {
        File(folder, id).delete()
    }

    override fun deleteAll() {
        folder.deleteRecursively()
        key.delete()
    }

    private companion object {
        /** Long enough to open the list and write to it right after the user was asked, and no longer. */
        const val UNLOCKED_SECONDS = 30
    }
}

/**
 * The one document that version 0.1.0-rc.1 could remember: a single sealed opening, with DG1 in it, under a key that
 * asked for nothing. It is read once, to move the document into the list, and then deleted with its key.
 */
class FirstVersionOpening(context: Context) {
    private val file = File(context.filesDir, "opening.v1")
    private val key = KeystoreKey("ipp-opening-v1")

    fun exists() = file.isFile

    /** Null if it cannot be opened any more: then there is nothing to move. */
    fun read(): DocumentOpening? = try {
        DocumentOpening.decode(key.open(file.readBytes()))
    } catch (e: GeneralSecurityException) {
        null
    } catch (e: IllegalArgumentException) {
        null
    }

    fun delete() {
        file.delete()
        key.delete()
    }
}
