package org.smartsocialcontracts.passportproof.core.files

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import org.smartsocialcontracts.passportproof.core.flow.CircuitSelection
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import java.io.File
import kotlin.random.Random

class DownloadedCircuitsTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val repo = File(requireNotNull(System.getProperty("repo.root")))

    /** A document with an RSA chain and SHA-256, which the chip's RSA key answers for. */
    private val needed = listOf("reg_dsc_rsa4096_sha256", "reg_sod_rsa2048_sha256", "reg_dg_sha256", "request_aa_rsa")
    private val steps = listOf(CircuitSelection.REG_DSC, CircuitSelection.REG_SOD, CircuitSelection.REG_DG)

    private fun seed(number: Int) = Random(number).nextBytes(32)

    // The pins the app is built with.

    @Test
    fun everyCircuitTheAppCanSelectHasAPinAndNothingElseHasOne() {
        assertEquals("a new circuit needs its entry in canisters/registry/files.manifest.json", CircuitSelection.ALL, CircuitPins.ALL.keys)
    }

    @Test
    fun thePinsAreTheSha256OfTheCircuitsAsCompiledAndTheChunksCoverTheFile() {
        // circuits/app-assets.manifest.json is what circuits/scripts/build-app-assets writes from the source.
        val compiled = (MiniJson.parse(File(repo, "circuits/app-assets.manifest.json").readText()) as Map<*, *>)["sha256"] as Map<*, *>
        for ((circuit, pin) in CircuitPins.ALL) {
            assertEquals(circuit, "$circuit.json", pin.id)
            assertEquals(circuit, compiled[pin.id], pin.sha256)
            assertEquals("$circuit: one pin for every chunk of 1 MiB", ((pin.bytes + FilePin.CHUNK_BYTES - 1) / FilePin.CHUNK_BYTES).toInt(), pin.chunks.size)
            assertTrue(circuit, pin.chunks.all { it.matches(Regex("[0-9a-f]{64}")) })
        }
    }

    // What is fetched besides what a document needs (T16).

    @Test
    fun withEachRegistrationCircuitComeTwoOthersOfItsStepAndWithARequestCircuitAllOfThem() {
        val fetched = Blur(seed(1)).with(needed)
        assertTrue("what the document needs is among them", fetched.containsAll(needed))
        for (step in steps) assertEquals("the needed one and two others", 1 + Blur.OTHERS, fetched.count { it in step })
        assertTrue("every request circuit", fetched.containsAll(CircuitSelection.REQUEST))
        assertEquals(3 * (1 + Blur.OTHERS) + CircuitSelection.REQUEST.size, fetched.size)
        assertEquals("no circuit twice", fetched.size, fetched.toSet().size)
        // A remembered document needs its request circuit only: all four come, whichever it is.
        assertEquals(CircuitSelection.REQUEST, Blur(seed(1)).with(listOf("request_noaa")).toSet())
        assertEquals(Blur(seed(1)).with(listOf("request_noaa")), Blur(seed(1)).with(listOf("request_aa_ecdsa_p256")))
    }

    @Test
    fun theSameDocumentAlwaysBringsTheSameFilesOnOnePhoneAndOtherOnesOnAnother() {
        // Trying again after a download broke must not show a watcher a second, different set: what is in both would be the document's.
        assertEquals(Blur(seed(1)).with(needed), Blur(seed(1)).with(needed))
        val sets = (1..20).map { Blur(seed(it)).with(needed).toSet() }.toSet()
        assertTrue("other phones draw other circuits: ${sets.size} different sets of 20", sets.size >= 15)
    }

    @Test
    fun theOthersAreDrawnEvenlyFromTheirStep() {
        // Over many phones every other circuit of the step is drawn about as often as any: 2 of 14 for the 15 of reg_dsc.
        val phones = 2_000
        val drawn = (1..phones).flatMap { Blur(seed(it)).with(listOf("reg_dsc_rsa4096_sha256")) - "reg_dsc_rsa4096_sha256" }.groupingBy { it }.eachCount()
        assertEquals("every other circuit of the step is drawn by some phone", CircuitSelection.REG_DSC - "reg_dsc_rsa4096_sha256", drawn.keys)
        val expected = phones * Blur.OTHERS / (CircuitSelection.REG_DSC.size - 1)
        for ((circuit, times) in drawn) assertTrue("$circuit was drawn $times times, about $expected expected", times in expected * 3 / 4..expected * 5 / 4)
    }

    @Test
    fun theOrderOfTheDownloadDoesNotSayWhichCircuitsAreNeeded() {
        // The needed circuit is not first, last or anywhere in particular: over many phones it is at every place of its three about equally.
        val places = (1..900).map { number ->
            Blur(seed(number)).with(listOf("reg_dg_sha256")).indexOf("reg_dg_sha256")
        }.groupingBy { it }.eachCount()
        assertEquals(setOf(0, 1, 2), places.keys)
        for ((place, times) in places) assertTrue("place $place: $times of 900", times in 225..375)
        // And the order of two files is the same whichever of them a document needs.
        val phone = Blur(seed(5))
        val one = phone.with(needed)
        val other = phone.with(one.filter { it !in needed && it !in CircuitSelection.REQUEST } + "request_noaa")
        val both = one.filter { it in other }
        assertTrue(both.size > 4)
        assertEquals(both, other.filter { it in one })
    }

    // Fetching and reading.

    private val files = (needed + listOf("reg_dsc_p256_sha256", "request_noaa")).map { TestFile.of("$it.json", chunks = 0, tail = 1000 + it.length) }
    private val pins = files.associate { it.id.removeSuffix(".json") to it.pin }
    private val store get() = FileStore(File(folder.root, "circuits"))

    /** These files are fetched for the made-up pins above, with nothing added unless a test says what. */
    private fun circuits(registry: FakeFiles, widen: (List<String>) -> List<String> = { it }) = DownloadedCircuits(store, FileDownloader(registry::chunk), widen, pins)

    @Test
    fun whatARunNeedsIsFetchedOnceWithWhatIsAddedToItAndThenReadFromThePhone() {
        val registry = FakeFiles(files)
        val progress = mutableListOf<Pair<Long, Long>>()
        val wanted = listOf("reg_dsc_rsa4096_sha256", "reg_dg_sha256")
        val fetchedFor = circuits(registry) { needed -> listOf("reg_dsc_p256_sha256") + needed }
        assertThrows("before it is fetched it is not there", ProverException::class.java) { fetchedFor.circuit("reg_dg_sha256") }

        fetchedFor.prepare(wanted) { done, total -> progress.add(done to total) }
        assertEquals("in the order that was given", listOf("reg_dsc_p256_sha256.json", "reg_dsc_rsa4096_sha256.json", "reg_dg_sha256.json"), registry.asked.map { it.first })
        val total = listOf("reg_dsc_rsa4096_sha256", "reg_dg_sha256", "reg_dsc_p256_sha256").sumOf { pins.getValue(it).bytes }
        assertEquals("the last report is all of it", total to total, progress.last())
        assertTrue("the reports only grow", progress.zipWithNext().all { (a, b) -> a.first < b.first })
        assertArrayEquals(files.single { it.id == "reg_dg_sha256.json" }.content, fetchedFor.circuit("reg_dg_sha256"))

        registry.asked.clear()
        progress.clear()
        fetchedFor.prepare(wanted) { done, total -> progress.add(done to total) }
        assertEquals("nothing is asked for again", emptyList<Pair<String, Int>>(), registry.asked)
        assertEquals("and nothing is reported, so the screen shows no download", emptyList<Pair<Long, Long>>(), progress)
    }

    @Test
    fun everythingCanBeFetchedAtOnceAndThenNoDocumentNeedsADownload() {
        val registry = FakeFiles(files)
        val all = circuits(registry)
        all.fetchAll { _, _ -> }
        assertEquals(pins.size, store.count(pins.values))
        registry.asked.clear()
        all.prepare(needed) { _, _ -> }
        assertEquals(emptyList<Pair<String, Int>>(), registry.asked)
        for ((circuit, pin) in pins) assertArrayEquals(circuit, files.single { it.pin === pin }.content, all.circuit(circuit))
    }

    @Test
    fun aCircuitThisVersionDoesNotKnowIsRefusedNotGuessed() {
        val all = circuits(FakeFiles(files))
        assertThrows(ProverException::class.java) { all.prepare(listOf("reg_dsc_rsa8192_sha256")) { _, _ -> } }
        assertThrows(ProverException::class.java) { all.circuit("../request_noaa") }
    }
}
