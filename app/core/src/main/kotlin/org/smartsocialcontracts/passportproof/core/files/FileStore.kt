package org.smartsocialcontracts.passportproof.core.files

import java.io.File

/**
 * The downloaded files on the phone, in a folder of the app's own that the system does not back up. A file stands under
 * its id only after all of it hashed to its pin; until then it is `<id>.part`. The folder holds public files and nothing
 * else: no note of which document they were fetched for.
 */
class FileStore(private val dir: File) {
    /** Whether [pin]'s file is here, by its size. Its content is checked each time it is read ([read]). */
    fun has(pin: FilePin): Boolean = File(dir, pin.id).length() == pin.bytes

    /** The file, if it is here and still hashes to its pin. One that does not is deleted, and so fetched again. */
    fun read(pin: FilePin): ByteArray? {
        val file = File(dir, pin.id)
        if (!file.isFile) return null
        val bytes = file.readBytes()
        if (Sha256.of(bytes) == pin.sha256) return bytes
        file.delete()
        return null
    }

    /** Where a download of [pin] is written until all of it is there. */
    fun partial(pin: FilePin): File {
        dir.mkdirs()
        return File(dir, pin.id + PARTIAL)
    }

    /** Puts a finished download in its place with one rename, if it is the pinned file. If it is not, it is deleted. */
    fun accept(pin: FilePin): Boolean {
        val part = partial(pin)
        if (part.length() == pin.bytes && Sha256.of(part) == pin.sha256 && part.renameTo(File(dir, pin.id))) return true
        part.delete()
        return false
    }

    fun count(pins: Collection<FilePin>): Int = pins.count(::has)

    /** The bytes of everything in the folder, unfinished downloads included: what [clear] frees. */
    val bytes: Long get() = dir.listFiles().orEmpty().sumOf { it.length() }

    fun clear() {
        dir.deleteRecursively()
    }

    private companion object {
        const val PARTIAL = ".part"
    }
}
