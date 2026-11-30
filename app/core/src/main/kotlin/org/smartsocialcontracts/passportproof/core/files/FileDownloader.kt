package org.smartsocialcontracts.passportproof.core.files

import org.smartsocialcontracts.passportproof.core.ic.IcRejectedException
import org.smartsocialcontracts.passportproof.core.protocol.FileChunk
import java.io.IOException
import java.io.RandomAccessFile

/** Why a file could not be had from the registry. The screen has a sentence for each, in every language. */
enum class FileFailure {
    /** The registry does not serve the file: it is not uploaded there yet (404), or it has no files at all. */
    NOT_SERVED,

    /** What came is not the pinned file. Nothing of it is used. */
    NOT_THE_FILE,
}

class FileException(val failure: FileFailure, message: String) : Exception(message)

/**
 * Fetches pinned files from a registry. [chunkOf] asks it for one chunk of a file (`RegistryApi.fileChunk`): the registry
 * is the one of the request, which the app has checked against its own list, never one that a link or a reply names.
 */
class FileDownloader(private val chunkOf: (fileId: String, chunk: Int) -> FileChunk) {
    /**
     * Brings [pin]'s file into [store]. It comes chunk by chunk, and each chunk is checked against its pin before it is
     * written, so a download that breaks goes on where it stopped and a wrong answer costs one chunk. When all chunks are
     * there the whole file is checked against its sha256 and moved into place with one rename. [onBytes] is told of every
     * chunk that is there, those an earlier try left included.
     */
    @Throws(IOException::class, FileException::class)
    fun fetch(pin: FilePin, store: FileStore, onBytes: (Int) -> Unit) {
        RandomAccessFile(store.partial(pin), "rw").use { file ->
            var index = 0
            // What an earlier try left: the leading chunks that are whole and still hash to their pins.
            while (index < pin.chunks.size && file.length() - file.filePointer >= pin.chunkBytes(index)) {
                val start = file.filePointer
                val chunk = ByteArray(pin.chunkBytes(index)).also(file::readFully)
                if (Sha256.of(chunk) != pin.chunks[index]) {
                    file.seek(start)
                    break
                }
                onBytes(chunk.size)
                index++
            }
            file.setLength(file.filePointer)
            while (index < pin.chunks.size) {
                val chunk = chunk(pin, index)
                file.write(chunk)
                onBytes(chunk.size)
                index++
            }
        }
        if (!store.accept(pin)) throw FileException(FileFailure.NOT_THE_FILE, "${pin.id} as a whole is not the pinned file")
    }

    /** One chunk, taken only if the registry answered 200 with exactly the pinned number of bytes and they hash to the pin. */
    private fun chunk(pin: FilePin, index: Int): ByteArray {
        val answer = try {
            chunkOf(pin.id, index)
        } catch (e: IcRejectedException) {
            // A registry that has no files at all (one from before it could serve them) rejects the question itself.
            throw FileException(FileFailure.NOT_SERVED, "The registry would not answer for ${pin.id}: ${e.message}")
        }
        if (answer.status != HTTP_OK) throw FileException(FileFailure.NOT_SERVED, "The registry answered ${answer.status} for ${pin.id}")
        if (answer.body.size != pin.chunkBytes(index) || Sha256.of(answer.body) != pin.chunks[index]) {
            throw FileException(FileFailure.NOT_THE_FILE, "Chunk $index of ${pin.id} is not the pinned one")
        }
        return answer.body
    }

    private companion object {
        const val HTTP_OK = 200
    }
}
