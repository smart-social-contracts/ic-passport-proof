package org.smartsocialcontracts.passportproof

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.smartsocialcontracts.passportproof.core.flow.DocumentOpening
import org.smartsocialcontracts.passportproof.core.flow.OpeningStore
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The one document opening the user chose to remember (R1): AES-256-GCM under a key that lives in the Android Keystore
 * and cannot be exported, in a file the system does not back up. [delete] removes the file and the key, so that one tap
 * leaves nothing behind. If the key is gone or the file does not decrypt, the opening is treated as not there.
 */
class KeystoreOpeningStore(context: Context) : OpeningStore {
    private val file = File(context.filesDir, FILE_NAME)

    override fun exists() = file.isFile

    override fun save(opening: DocumentOpening) {
        val cipher = Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, key())
            updateAAD(AAD)
        }
        file.writeBytes(cipher.iv + cipher.doFinal(opening.encode()))
    }

    override fun load(): DocumentOpening? {
        if (!file.isFile) return null
        return try {
            val raw = file.readBytes()
            val cipher = Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, raw, 0, IV_BYTES))
                updateAAD(AAD)
            }
            DocumentOpening.decode(cipher.doFinal(raw, IV_BYTES, raw.size - IV_BYTES))
        } catch (e: GeneralSecurityException) {
            null
        } catch (e: IllegalArgumentException) {
            null
        }
    }

    override fun delete() {
        file.delete()
        val keyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
        if (keyStore.containsAlias(ALIAS)) keyStore.deleteEntry(ALIAS)
    }

    private fun key(): SecretKey {
        val keyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
        (keyStore.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).apply { init(spec) }.generateKey()
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val ALIAS = "ipp-opening-v1"
        const val FILE_NAME = "opening.v1"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BITS = 128
        val AAD = "ipp-opening-v1".toByteArray()
    }
}
