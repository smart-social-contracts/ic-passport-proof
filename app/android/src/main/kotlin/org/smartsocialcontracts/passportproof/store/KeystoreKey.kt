package org.smartsocialcontracts.passportproof.store

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * An AES-256-GCM key that lives in the Android Keystore and cannot be exported (R1). What it seals is a nonce followed
 * by the ciphertext, bound to the key's name. [delete] removes the key, so that what it sealed can never be opened again.
 *
 * A key [behindScreenLock] works only for [UNLOCKED_SECONDS] after the user proved to the phone who they are (screen
 * lock or fingerprint). Outside that time [seal] and [open] throw `UserNotAuthenticatedException`, and the app asks
 * ([DeviceAuth]). Such a key cannot be made on a phone without a screen lock, and it dies when the lock is removed. It
 * is kept in the phone's StrongBox chip where there is one.
 */
class KeystoreKey(private val alias: String, private val behindScreenLock: Boolean = false) {
    @Throws(GeneralSecurityException::class)
    fun seal(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, key())
            updateAAD(alias.toByteArray())
        }
        return cipher.iv + cipher.doFinal(plain)
    }

    @Throws(GeneralSecurityException::class)
    fun open(sealed: ByteArray): ByteArray {
        if (sealed.size < IV_BYTES) throw GeneralSecurityException()
        val cipher = Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, sealed, 0, IV_BYTES))
            updateAAD(alias.toByteArray())
        }
        return cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES)
    }

    fun delete() {
        val keyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
    }

    private fun key(): SecretKey {
        val keyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
        (keyStore.getKey(alias, null) as? SecretKey)?.let { return it }
        if (behindScreenLock && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                return generate(inStrongBox = true)
            } catch (e: ProviderException) {
                // Most phones have no StrongBox: the key then lives in the Keystore's usual hardware. Phones say so in
                // different ways: StrongBoxUnavailableException is one kind of ProviderException, and a StrongBox that is
                // there but cannot make this key fails with another, so every one of them falls back.
            }
        }
        return generate(inStrongBox = false)
    }

    private fun generate(inStrongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
        if (behindScreenLock) requireUser(spec)
        if (inStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) spec.setIsStrongBoxBacked(true)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).apply { init(spec.build()) }.generateKey()
    }

    private fun requireUser(spec: KeyGenParameterSpec.Builder) {
        spec.setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            spec.setUserAuthenticationParameters(UNLOCKED_SECONDS, KeyProperties.AUTH_DEVICE_CREDENTIAL or KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION") // The only form before Android 11.
            spec.setUserAuthenticationValidityDurationSeconds(UNLOCKED_SECONDS)
        }
        // Also refuse while the phone itself is locked. Only from Android 15: before it, such a key stayed unusable
        // after the phone was unlocked by a face or a trusted device, and the list would look empty to its owner.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) spec.setUnlockedDeviceRequired(true)
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BITS = 128

        /** Long enough to open the list and write to it right after the user was asked, and no longer. */
        const val UNLOCKED_SECONDS = 30
    }
}
