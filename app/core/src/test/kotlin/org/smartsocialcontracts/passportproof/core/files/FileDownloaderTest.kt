package org.smartsocialcontracts.passportproof.core.files

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.smartsocialcontracts.passportproof.core.ic.IcRejectedException
import org.smartsocialcontracts.passportproof.core.protocol.FileChunk
import java.io.File
import java.io.IOException

/** A file of the registry made up for a test, and the pin an app would have for it. */
class TestFile(val id: String, val content: ByteArray) {
    val chunks: List<ByteArray> = (content.indices step FilePin.CHUNK_BYTES).map { content.copyOfRange(it, minOf(it + FilePin.CHUNK_BYTES, content.size)) }
    val pin = FilePin(id, content.size.toLong(), Sha256.of(content), chunks.map(Sha256::of))

    companion object {
        /** [chunks] whole chunks and [tail] bytes more, different for every [id]. */
        fun of(id: String, chunks: Int, tail: Int) = TestFile(id, ByteArray(chunks * FilePin.CHUNK_BYTES + tail) { (it * 31 + id.hashCode() + it / 4096).toByte() })
    }
}

/** A registry that serves [files], and notes what it was asked for. [answer] can stand in for it, chunk by chunk. */
class FakeFiles(private val files: List<TestFile>, private val answer: (TestFile, Int) -> FileChunk? = { _, _ -> null }) {
    val asked = mutableListOf<Pair<String, Int>>()

    fun chunk(fileId: String, index: Int): FileChunk {
        asked.add(fileId to index)
        val file = files.firstOrNull { it.id == fileId } ?: return FileChunk(404, "there is no such file".toByteArray())
        return answer(file, index) ?: FileChunk(200, file.chunks[index])
    }
}

class FileDownloaderTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val file = TestFile.of("three.json", chunks = 2, tail = 12_345)
    private val dir get() = File(folder.root, "circuits")
    private val store get() = FileStore(dir)

    private fun fetch(files: FakeFiles, pin: FilePin = file.pin, seen: MutableList<Int> = mutableListOf()) = FileDownloader(files::chunk).fetch(pin, store) { seen.add(it) }

    private fun failure(files: FakeFiles, pin: FilePin = file.pin) = assertThrows(FileException::class.java) { fetch(files, pin) }.failure

    @Test
    fun aFileComesChunkByChunkAndStandsInItsPlaceOnlyWhenAllOfItIsRight() {
        val files = FakeFiles(listOf(file))
        val seen = mutableListOf<Int>()
        assertFalse(store.has(file.pin))
        fetch(files, seen = seen)
        assertEquals(listOf("three.json" to 0, "three.json" to 1, "three.json" to 2), files.asked)
        assertEquals(listOf(FilePin.CHUNK_BYTES, FilePin.CHUNK_BYTES, 12_345), seen)
        assertTrue(store.has(file.pin))
        assertArrayEquals(file.content, store.read(file.pin))
        assertEquals("nothing but the file is left", listOf("three.json"), dir.list()!!.toList())
        assertEquals(file.content.size.toLong(), store.bytes)
    }

    @Test
    fun aDownloadThatBrokeGoesOnWhereItStopped() {
        val broken = FakeFiles(listOf(file)) { _, index -> if (index == 1) throw IOException("the connection was lost") else null }
        assertThrows(IOException::class.java) { fetch(broken) }
        assertFalse("an unfinished file is not in place", store.has(file.pin))
        assertNull(store.read(file.pin))
        assertEquals(listOf("three.json.part"), dir.list()!!.toList())

        val files = FakeFiles(listOf(file))
        val seen = mutableListOf<Int>()
        fetch(files, seen = seen)
        assertEquals("the chunk that was there is not asked for again", listOf("three.json" to 1, "three.json" to 2), files.asked)
        assertEquals("but it counts towards what is there", listOf(FilePin.CHUNK_BYTES, FilePin.CHUNK_BYTES, 12_345), seen)
        assertArrayEquals(file.content, store.read(file.pin))
    }

    @Test
    fun whatAnEarlierTryLeftIsCheckedBeforeItIsBuiltOn() {
        dir.mkdirs()
        // Two chunks are there, and the second is not the right one: only the first is kept.
        File(dir, "three.json.part").writeBytes(file.chunks[0] + ByteArray(FilePin.CHUNK_BYTES) { 7 } + ByteArray(100))
        val files = FakeFiles(listOf(file))
        fetch(files)
        assertEquals(listOf("three.json" to 1, "three.json" to 2), files.asked)
        assertArrayEquals(file.content, store.read(file.pin))
    }

    @Test
    fun aChunkThatIsNotThePinnedOneIsNotWritten() {
        val wrongChunks = mapOf<String, (ByteArray) -> ByteArray>(
            "one bit flipped" to { it.copyOf().also { bytes -> bytes[5] = (bytes[5].toInt() xor 1).toByte() } },
            "cut short" to { it.copyOf(it.size - 1) },
            "one byte too many" to { it + 0 },
            "nothing" to { ByteArray(0) },
        )
        for ((what, wrong) in wrongChunks) {
            folder.root.listFiles()!!.forEach { it.deleteRecursively() }
            val files = FakeFiles(listOf(file)) { asked, index -> if (index == 1) FileChunk(200, wrong(asked.chunks[1])) else null }
            assertEquals(what, FileFailure.NOT_THE_FILE, failure(files))
            assertFalse(what, store.has(file.pin))
            assertEquals("$what: the chunk before it stays, the wrong one is not kept", FilePin.CHUNK_BYTES.toLong(), File(dir, "three.json.part").length())
            assertEquals("$what: it stops at the wrong chunk", 2, files.asked.size)
        }
    }

    @Test
    fun onlyAnAnswerOf200IsAFile() {
        // 404: the file is not uploaded (yet). 503 and 500: something on the way would not pass it on.
        for (status in listOf(404, 503, 500, 206, 301)) {
            val files = FakeFiles(listOf(file)) { asked, index -> FileChunk(status, asked.chunks[index]) }
            assertEquals("$status", FileFailure.NOT_SERVED, failure(files))
            assertFalse(store.has(file.pin))
        }
        assertEquals("a file the registry does not have", FileFailure.NOT_SERVED, failure(FakeFiles(emptyList())))
        // A registry from before it served files rejects the query itself.
        val noFiles = FakeFiles(listOf(file)) { _, _ -> throw IcRejectedException(5, "Canister has no query method 'http_request'", null) }
        assertEquals(FileFailure.NOT_SERVED, failure(noFiles))
    }

    @Test
    fun theWholeFileMustHashToItsPinToo() {
        // Every chunk is the pinned one, but the file's own pin is another file's: it is not put in place.
        val pin = FilePin(file.id, file.pin.bytes, Sha256.of(ByteArray(3)), file.pin.chunks)
        assertEquals(FileFailure.NOT_THE_FILE, failure(FakeFiles(listOf(file)), pin))
        assertFalse(store.has(pin))
        assertEquals("nothing is left of it", emptyList<String>(), dir.list()!!.toList())
    }

    @Test
    fun aStoredFileThatNoLongerHashesToItsPinIsDeletedNotUsed() {
        fetch(FakeFiles(listOf(file)))
        val stored = File(dir, "three.json")
        stored.writeBytes(file.content.copyOf().also { it[100] = (it[100] + 1).toByte() })
        assertTrue("its size is still right", store.has(file.pin))
        assertNull(store.read(file.pin))
        assertFalse("so that it is fetched again", stored.exists())
    }

    @Test
    fun clearingRemovesEverythingUnfinishedDownloadsIncluded() {
        val other = TestFile.of("other.json", chunks = 0, tail = 500)
        fetch(FakeFiles(listOf(file)))
        assertThrows(FileException::class.java) { fetch(FakeFiles(listOf(other)) { _, _ -> FileChunk(404, ByteArray(0)) }, other.pin) }
        assertEquals(1, store.count(listOf(file.pin, other.pin)))
        store.clear()
        assertEquals(0, store.count(listOf(file.pin, other.pin)))
        assertEquals(0L, store.bytes)
        assertFalse(dir.exists())
    }

    @Test
    fun theLastChunkIsWhatIsLeftAndAFileOfWholeChunksHasNoShortOne() {
        assertEquals(listOf(FilePin.CHUNK_BYTES, FilePin.CHUNK_BYTES, 12_345), file.pin.chunks.indices.map(file.pin::chunkBytes))
        val whole = TestFile.of("whole.json", chunks = 1, tail = 0)
        assertEquals(listOf(FilePin.CHUNK_BYTES), whole.pin.chunks.indices.map(whole.pin::chunkBytes))
        fetch(FakeFiles(listOf(whole)), whole.pin)
        assertArrayEquals(whole.content, store.read(whole.pin))
    }
}
