package org.smartsocialcontracts.passportproof.core.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import org.smartsocialcontracts.passportproof.core.flow.CircuitSelection
import java.io.File

/**
 * The pins the app is built with (the build writes them from canisters/registry/files.manifest.json) against what the
 * rest of the repository says: the circuits the app can select, and the sha256 of each as it is compiled from source.
 */
class CircuitPinsTest {
    private val repo = File(requireNotNull(System.getProperty("repo.root")))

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
}
