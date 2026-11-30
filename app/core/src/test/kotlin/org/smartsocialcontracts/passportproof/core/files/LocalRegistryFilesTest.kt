package org.smartsocialcontracts.passportproof.core.files

import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import org.smartsocialcontracts.passportproof.core.ic.CertificateVerifier
import org.smartsocialcontracts.passportproof.core.ic.IcAgent
import org.smartsocialcontracts.passportproof.core.ic.IcHttpTransport
import org.smartsocialcontracts.passportproof.core.ic.Principal
import org.smartsocialcontracts.passportproof.core.ic.hexToBytes
import org.smartsocialcontracts.passportproof.core.protocol.RegistryClient
import java.io.File

/**
 * The download against a real registry canister: every circuit the app pins is fetched from a local IC through the app's
 * own client, as on a phone, and must end up in place under its pin. It needs a local IC whose registry holds the files
 * (`IPP_FILES_DIR=... canisters/scripts/deploy-local.sh`), so it runs only when the build is told where one is:
 *
 *     tools/build.sh -Pipp.localIc=<canisters.json of deploy-local> :core:test --tests '*LocalRegistryFilesTest'
 *
 * Without that it is skipped, and says so. The other tests of this folder need no canister.
 */
class LocalRegistryFilesTest {
    @get:Rule
    val folder = TemporaryFolder()

    @Test
    fun everyPinnedCircuitComesFromTheRegistryOfALocalIc() {
        val described = System.getProperty("ipp.localIc").orEmpty()
        assumeTrue("no local IC was given (-Pipp.localIc=<canisters.json>)", described.isNotEmpty())
        val localIc = MiniJson.parse(File(described).readText()) as Map<*, *>
        val agent = IcAgent((localIc["gateway"] as String).trimEnd('/'), IcHttpTransport(allowLocal = true), CertificateVerifier((localIc["root_key"] as String).hexToBytes()))
        val registry = RegistryClient(agent, Principal.fromText(localIc["registry"] as String))
        val store = FileStore(folder.newFolder("circuits"))
        var reported = 0L to 0L

        DownloadedCircuits(store, FileDownloader(registry::fileChunk), widen = { it }).fetchAll { done, total -> reported = done to total }

        val pins = CircuitPins.ALL.values
        assertEquals("every circuit is in place", pins.size, store.count(pins))
        assertEquals("and all of their bytes were reported", pins.sumOf { it.bytes }.let { it to it }, reported)
        // A file is read only if it still hashes to its pin: the largest has six chunks of 1 MiB, each one query's answer.
        for (pin in pins) assertEquals(pin.id, pin.bytes, store.read(pin)?.size?.toLong())
    }
}
