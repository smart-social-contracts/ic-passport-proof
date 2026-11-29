package org.smartsocialcontracts.passportproof.core.flow

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.chip.AccessMethod
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import java.io.File

/**
 * What "Copy technical details" puts on the clipboard: algorithm names, object identifiers, key sizes and the app's
 * version, and nothing a person could be recognised by. Checked for every synthetic document.
 */
class TechnicalDetailsTest {
    private val documents = File(WitnessTestSupport.root, "tools/synthetic-passport/documents")
    private val profiles = documents.listFiles { f -> f.isDirectory }!!.map { it.name }.sorted()

    /** A line is a fixed label, then words made of letters, digits and the punctuation of names and identifiers. */
    private val line = Regex("""(app version|data group hash|signed attributes hash|document signature|document signer key|certificate signature|chip key|chip settings|security file): [A-Za-z0-9 .,()-]+""")

    private fun details(profile: String) = TechnicalDetails.of(WitnessTestSupport.chip(profile), "0.1.0-rc.1")

    @Test
    fun namesTheAlgorithmsOfADocument() {
        assertEquals(
            """
            app version: 0.1.0-rc.1
            data group hash: SHA-256 (2.16.840.1.101.3.4.2.1)
            signed attributes hash: SHA-256 (2.16.840.1.101.3.4.2.1)
            document signature: RSA with SHA-256 (1.2.840.113549.1.1.11)
            document signer key: RSA (1.2.840.113549.1.1.1), 2048 bits, exponent 65537
            certificate signature: RSA with SHA-256 (1.2.840.113549.1.1.11)
            chip key: RSA (1.2.840.113549.1.1.1), 1024 bits, exponent 65537
            """.trimIndent(),
            details("rsa_aa"),
        )
        assertTrue(details("ecdsa_noaa"), details("ecdsa_noaa").contains("chip key: none"))
        assertTrue(details("rsa_pss"), details("rsa_pss").contains("RSASSA-PSS (1.2.840.113549.1.1.10), hash SHA-256"))
        assertTrue(details("brainpool384"), details("brainpool384").contains("brainpoolP384r1"))
        assertTrue(details("dg_sha1_sa_sha256"), details("dg_sha1_sa_sha256").contains("data group hash: SHA-1 (1.3.14.3.2.26)\nsigned attributes hash: SHA-256"))
    }

    @Test
    fun saysNothingAboutTheHolderForAnyDocument() {
        assertTrue(profiles.size >= 30)
        for (profile in profiles) {
            val text = details(profile)
            for (row in text.lines()) assertTrue("$profile: unexpected line '$row'", line.matches(row))

            val passport = MiniJson.parse(File(documents, "$profile/passport.json").readText()) as Map<*, *>
            val key = passport["access_key"] as Map<*, *>
            val mrzWords = (passport["mrz"] as List<*>).flatMap { (it as String).split('<') }.filter { it.length >= 4 }
            val personal = mrzWords + listOf(key["document_number"], key["date_of_birth"], key["date_of_expiry"]).map { it as String }
            for (value in personal) assertTrue("$profile: the details contain '$value'", !text.contains(value, ignoreCase = true))
        }
    }

    @Test
    fun aFileThatCannotBeReadIsNamedNotQuoted() {
        val chip = WitnessTestSupport.chip("rsa_aa")
        val broken = ChipData(chip.com, chip.dg1, chip.dg1, chip.dg1, AccessMethod.BAC, ActiveAuthOutcome.NotSupported, dg14 = chip.dg1)
        assertEquals(
            "app version: 1\nsecurity file: not readable\nchip key: not readable\nchip settings: not readable",
            TechnicalDetails.of(broken, "1"),
        )
    }
}
