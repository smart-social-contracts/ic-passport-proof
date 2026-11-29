package org.smartsocialcontracts.passportproof.core.prover

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.security.MessageDigest

class SrsFilesTest {
    @get:Rule
    val folder = TemporaryFolder()

    private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private val one = ByteArray(1000) { it.toByte() }
    private val two = ByteArray(128) { (it * 3).toByte() }
    private val srs = SrsFiles(mapOf("a.dat" to sha(one), "b.dat" to sha(two)))
    private val apk = mapOf("srs/a.dat" to one, "srs/b.dat" to two)

    private fun open(opened: MutableList<String> = mutableListOf()): (String) -> java.io.InputStream = { name ->
        opened.add(name)
        ByteArrayInputStream(apk[name] ?: throw IOException("no $name in the APK"))
    }

    @Test
    fun copiesBothFilesOnFirstUse() {
        val dir = srs.ensure(File(folder.root, "srs"), open())
        assertArrayEquals(one, File(dir, "a.dat").readBytes())
        assertArrayEquals(two, File(dir, "b.dat").readBytes())
        assertFalse("no partial file is left", dir.listFiles()!!.any { it.name.endsWith(".part") })
    }

    @Test
    fun checksButDoesNotCopyFilesThatAreAlreadyRight() {
        val dir = File(folder.root, "srs")
        srs.ensure(dir, open())
        val opened = mutableListOf<String>()
        srs.ensure(dir, open(opened))
        assertEquals(emptyList<String>(), opened)
    }

    @Test
    fun replacesAFileThatNoLongerMatches() {
        val dir = File(folder.root, "srs")
        srs.ensure(dir, open())
        File(dir, "a.dat").writeBytes(ByteArray(10))
        val opened = mutableListOf<String>()
        srs.ensure(dir, open(opened))
        assertEquals(listOf("srs/a.dat"), opened)
        assertArrayEquals(one, File(dir, "a.dat").readBytes())
    }

    @Test
    fun refusesAnApkWhoseFileIsNotThePinnedOne() {
        val wrong = SrsFiles(mapOf("a.dat" to sha(ByteArray(5))))
        val dir = File(folder.root, "srs")
        assertThrows(ProverException::class.java) { wrong.ensure(dir, open()) }
        assertFalse(File(dir, "a.dat").exists())
        assertFalse(File(dir, "a.dat.part").exists())
    }

    @Test
    fun saysSoWhenTheApkHasNoSrs() {
        val e = assertThrows(ProverException::class.java) { srs.ensure(File(folder.root, "srs")) { throw IOException("missing") } }
        assertTrue(e.message!!.contains("not part of this build"))
    }

    @Test
    fun theAppPinsTheHashesOfSrsSh() {
        // app/prover-native/srs.sh is the source of the SRS; the app must check the same two files.
        val script = File(requireNotNull(System.getProperty("repo.root")), "app/prover-native/srs.sh").readText()
        assertEquals(Regex("G1_SHA256=([0-9a-f]{64})").find(script)!!.groupValues[1], SrsFiles.PINNED.getValue(SrsFiles.G1))
        assertEquals(Regex("G2_SHA256=([0-9a-f]{64})").find(script)!!.groupValues[1], SrsFiles.PINNED.getValue(SrsFiles.G2))
    }
}
