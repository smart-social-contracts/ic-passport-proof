package org.smartsocialcontracts.passportproof.core.files

import org.smartsocialcontracts.passportproof.core.ic.toHex
import java.io.File
import java.security.MessageDigest

/**
 * One file the registry canister serves (canisters/README.md, "Files"), as this build of the app pins it: its size, the
 * sha256 of the whole file, and the sha256 of each of its chunks of [CHUNK_BYTES]. The canister is a place to download
 * from, not a source of trust: a file is used only if it is exactly what is pinned here.
 */
class FilePin(val id: String, val bytes: Long, val sha256: String, val chunks: List<String>) {
    /** The size of chunk [index]: [CHUNK_BYTES], except for the last one. */
    fun chunkBytes(index: Int): Int = if (index < chunks.lastIndex) CHUNK_BYTES else (bytes - CHUNK_BYTES.toLong() * chunks.lastIndex).toInt()

    companion object {
        /** The canister serves a file in pieces of this size (`?chunk=<n>`); the last piece is what is left. */
        const val CHUNK_BYTES = 1 shl 20
    }
}

/**
 * The pins of the 48 compiled circuits, by circuit id. The circuits are not in the APK; their pins are. The build writes
 * the list from canisters/registry/files.manifest.json, the manifest the canister is built with (core/build.gradle.kts),
 * so the app accepts exactly the files that canister takes in. `CircuitPinsTest` holds the list to
 * circuits/app-assets.manifest.json, the sha256 of the circuits as they are compiled from source.
 */
object CircuitPins {
    const val PROGRAM_SUFFIX = ".json"

    val ALL: Map<String, FilePin> = GENERATED_CIRCUIT_PINS.associateBy { it.id.removeSuffix(PROGRAM_SUFFIX) }
}

internal object Sha256 {
    fun of(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

    fun of(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(1 shl 16)
        file.inputStream().use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().toHex()
    }
}
