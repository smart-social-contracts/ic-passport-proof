package org.smartsocialcontracts.passportproof.store

import android.content.Context
import org.smartsocialcontracts.passportproof.core.history.HistoryCodec
import org.smartsocialcontracts.passportproof.core.history.HistoryEntry
import org.smartsocialcontracts.passportproof.core.ic.hexToBytes
import org.smartsocialcontracts.passportproof.core.ic.toHex
import org.smartsocialcontracts.passportproof.core.progress.ProvingSpeed
import java.io.File
import java.security.GeneralSecurityException
import java.security.SecureRandom

/**
 * The three things the app remembers about itself, in its private preferences (not backed up): whether the user wants a
 * history, how fast this phone proves, and a random value for its downloads. None says anything about a passport.
 */
class Settings(context: Context) {
    private val preferences = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    var historyOn: Boolean
        get() = preferences.getBoolean(HISTORY, HISTORY_ON_AT_FIRST)
        set(on) = preferences.edit().putBoolean(HISTORY, on).apply()

    /** One number, corrected by every proof this phone makes. Not which circuits it proved (see [ProvingSpeed]). */
    var provingSpeed: ProvingSpeed
        get() = ProvingSpeed(preferences.getFloat(SPEED, ProvingSpeed.FIRST_GUESS.toFloat()).toDouble())
        set(speed) = preferences.edit().putFloat(SPEED, speed.millisPerThousandGates.toFloat()).apply()

    /**
     * A random value this phone makes once. With it the app draws which other circuit files it fetches along with the
     * ones a document needs, and in which order (`Blur`), so that the same document always brings the same files.
     */
    val downloadSeed: ByteArray
        get() = preferences.getString(SEED, null)?.hexToBytes()
            ?: ByteArray(SEED_BYTES).also { seed ->
                SecureRandom().nextBytes(seed)
                preferences.edit().putString(SEED, seed.toHex()).apply()
            }

    private companion object {
        const val HISTORY = "history"
        const val SPEED = "proving_speed"
        const val SEED = "download_seed"
        const val SEED_BYTES = 32

        /**
         * Off until the user turns it on: R1 says to store nothing unless the user opts in. A product decision for the
         * maintainer; this constant is the one place to change it.
         */
        const val HISTORY_ON_AT_FIRST = false
    }
}

/**
 * The history of what this phone shared, newest first: one file, sealed with a Keystore key, in a folder the system
 * does not back up. Only on this phone. [clear] deletes the file and the key, so that nothing remains.
 */
class HistoryStore(context: Context) {
    private val file = File(context.filesDir, "history.v1")
    private val key = KeystoreKey("ipp-history-v1")

    /** Empty if there is none, or if what is there can no longer be opened. */
    fun entries(): List<HistoryEntry> {
        if (!file.isFile) return emptyList()
        return try {
            HistoryCodec.decode(key.open(file.readBytes()))
        } catch (e: GeneralSecurityException) {
            emptyList()
        } catch (e: IllegalArgumentException) {
            emptyList()
        }
    }

    fun add(entry: HistoryEntry) = save(listOf(entry) + entries())

    fun delete(entry: HistoryEntry) = save(entries() - entry)

    fun clear() {
        file.delete()
        key.delete()
    }

    private fun save(entries: List<HistoryEntry>) {
        if (entries.isEmpty()) clear() else file.writeBytes(key.seal(HistoryCodec.encode(entries)))
    }
}
