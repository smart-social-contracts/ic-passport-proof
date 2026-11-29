package org.smartsocialcontracts.passportproof.store

import android.app.Activity
import android.app.KeyguardManager

/**
 * Asks the user to prove to the phone who they are, with the screen lock or the fingerprint the phone already knows:
 * the system's own confirm screen (KeyguardManager). It needs no permission. The newer BiometricPrompt would need
 * USE_BIOMETRIC, and the app's permissions are NFC, INTERNET and CAMERA only (R7). A yes makes the Keystore key of
 * [DocumentFiles] work for a short while; the app never sees the PIN or the fingerprint.
 */
class DeviceAuth(private val activity: Activity) {
    private val keyguard = activity.getSystemService(KeyguardManager::class.java)
    private var waiting: ((Boolean) -> Unit)? = null

    /** False on a phone without a screen lock: there is nothing to confirm, and nothing can be remembered. */
    val available: Boolean get() = keyguard.isDeviceSecure

    fun ask(title: String, text: String, onAnswer: (Boolean) -> Unit) {
        @Suppress("DEPRECATION") // Deprecated in favour of BiometricPrompt, which needs a permission this app does not take.
        val confirm = keyguard.createConfirmDeviceCredentialIntent(title, text) ?: return onAnswer(false)
        waiting = onAnswer
        activity.startActivityForResult(confirm, REQUEST)
    }

    /** The activity passes its `onActivityResult` on to here. */
    fun onResult(requestCode: Int, resultCode: Int) {
        if (requestCode != REQUEST) return
        val answer = waiting
        waiting = null
        answer?.invoke(resultCode == Activity.RESULT_OK)
    }

    private companion object {
        const val REQUEST = 2
    }
}
