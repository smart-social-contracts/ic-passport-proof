package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.chip.AccessMethod
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import org.smartsocialcontracts.passportproof.core.ic.toHex
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey
import java.io.File
import java.math.BigInteger

/**
 * What "Copy technical details" puts on the clipboard: algorithm names, object identifiers, key sizes and the app's
 * version, and nothing a person, a document or a chip could be recognised by. Checked for every synthetic document.
 */
class TechnicalDetailsTest {
    private val documents = File(WitnessTestSupport.root, "tools/synthetic-passport/documents")
    private val profiles = documents.listFiles { f -> f.isDirectory }!!.map { it.name }.sorted()

    /** A line is a fixed label, then words made of letters, digits and the punctuation of names and identifiers. */
    private val line = Regex("""(app version|data group hash|signed attributes hash|document signature|document signer key|certificate signature|chip key|chip settings|security file): [A-Za-z0-9 .,()-]+""")

    /** A dotted object identifier, such as 2.16.840.1.101.3.4.2.1: the only long row of digits the text may hold. */
    private val identifier = Regex("""\d+(\.\d+)+""")

    /** Nine or more digits or hex digits in a row: the look of a key, a signature, a serial number or a hash, in decimal or in hex. */
    private val value = Regex("""[0-9A-Fa-f]{9,}""")

    private val exponent = Regex("""exponent (\S+)""")

    private fun details(profile: String) = TechnicalDetails.of(WitnessTestSupport.chip(profile), "0.1.0-rc.1")

    /** A number as it could be quoted: in decimal and in hex. Sixteen characters of either are enough to know it by. */
    private fun forms(number: BigInteger) = listOf(number.toString().take(16), number.toString(16).take(16))

    private fun forms(bytes: ByteArray) = forms(BigInteger(1, bytes)) + bytes.toHex().take(16)

    private fun forms(key: SignerKey) = when (key) {
        is SignerKey.Rsa -> forms(key.modulus)
        is SignerKey.Ec -> forms(key.x) + forms(key.y)
    }

    /** What belongs to this one document or chip and must not be in the text: its keys, its signatures, its certificate's serial number. */
    private fun valuesOf(chip: ChipData): List<String> {
        val sod = SodParts.parse(chip.sod)
        val serial = Certificate.getInstance(sod.signer.der).serialNumber.value
        val chipKey = chip.dg15?.let { forms(SignerKey.fromDg15(it)) }.orEmpty()
        val chipSettings = chip.dg14?.let { forms(it) }.orEmpty()
        return forms(sod.signer.key) + forms(sod.rawSignature) + forms(sod.signer.signature) + forms(serial) + chipKey + chipSettings
    }

    /** Every way in which [text] says more than it may. Empty for a text that keeps to names, identifiers and sizes. */
    private fun leaks(text: String, chip: ChipData, personal: List<String>): List<String> {
        val withoutIdentifiers = identifier.replace(text, "")
        return text.lines().filterNot(line::matches).map { "an unexpected line: $it" } +
            value.findAll(withoutIdentifiers).map { "a long value: ${it.value}" } +
            valuesOf(chip).filter { it.length >= 6 && text.contains(it, ignoreCase = true) }.map { "a value of this document: $it" } +
            exponent.findAll(text).map { it.groupValues[1] }.filterNot { it in setOf("3", "65537", "other") }.map { "an exponent: $it" } +
            personal.filter { text.contains(it, ignoreCase = true) }.map { "something personal: $it" }
    }

    /** The key the app derives from the document's number and dates and may keep to open the chip again: its PACE password (20 bytes) and BAC seed (the first 16), in hex. */
    private fun accessKeyForms(profile: String): List<String> {
        val key = (MiniJson.parse(File(documents, "$profile/passport.json").readText()) as Map<*, *>)["access_key"] as Map<*, *>
        val password = MrzKey.fromFields(key["document_number"] as String, key["date_of_birth"] as String, key["date_of_expiry"] as String).accessKey().mrzPassword
        return listOf(password.toHex(), password.copyOf(16).toHex())
    }

    /** The words of the machine readable zone, the document number, the dates and the access key of a synthetic document. */
    private fun personal(profile: String): List<String> {
        val passport = MiniJson.parse(File(documents, "$profile/passport.json").readText()) as Map<*, *>
        val key = passport["access_key"] as Map<*, *>
        val mrzWords = (passport["mrz"] as List<*>).flatMap { (it as String).split('<') }.filter { it.length >= 4 }
        return mrzWords + listOf(key["document_number"], key["date_of_birth"], key["date_of_expiry"]).map { it as String } + accessKeyForms(profile)
    }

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
    fun saysNothingAboutTheHolderTheDocumentOrTheChipForAnyDocument() {
        assertTrue(profiles.size >= 30)
        for (profile in profiles) {
            assertEquals(profile, emptyList<String>(), leaks(details(profile), WitnessTestSupport.chip(profile), personal(profile)))
        }
    }

    @Test
    fun aKeyASignatureOrASerialNumberInTheTextWouldBeNoticed() {
        // The check above must not be blind: a text that quoted any of these would have to fail it.
        val chip = WitnessTestSupport.chip("rsa_aa")
        val honest = details("rsa_aa")
        val sod = SodParts.parse(chip.sod)
        val chipKey = SignerKey.fromDg15(chip.dg15!!) as SignerKey.Rsa
        val quoted = listOf(
            "the chip key's modulus in decimal" to chipKey.modulus.toString(),
            "the chip key's modulus in hex" to chipKey.modulus.toString(16),
            "the document signer key in hex" to (sod.signer.key as SignerKey.Rsa).modulus.toString(16).uppercase(),
            "the document's signature" to sod.rawSignature.toHex(),
            "a serial number of twenty digits" to "73650912845503921764",
            "a piece of a key" to chipKey.modulus.toString(16).substring(40, 52),
            "an unusual exponent" to "exponent 17",
        )
        for ((what, planted) in quoted) {
            val text = honest.replace("1024 bits, exponent 65537", "1024 bits, $planted")
            assertTrue(what, leaks(text, chip, personal("rsa_aa")).isNotEmpty())
        }
        val point = SodParts.parse(WitnessTestSupport.chip("ecdsa_noaa").sod).signer.key as SignerKey.Ec
        val withPoint = details("ecdsa_noaa") + ", point " + point.x.toHex()
        assertTrue("a point of a curve", leaks(withPoint, WitnessTestSupport.chip("ecdsa_noaa"), personal("ecdsa_noaa")).isNotEmpty())
        assertEquals("the honest text passes", emptyList<String>(), leaks(honest, chip, personal("rsa_aa")))
    }

    @Test
    fun theKeyThatOpensTheChipIsInNoDocumentsTextAndWouldBeNoticedIfItWere() {
        for (profile in profiles) {
            val honest = details(profile)
            for (form in accessKeyForms(profile)) {
                assertTrue("$profile: the key $form is in the text", !honest.contains(form, ignoreCase = true))
                for (planted in listOf(form, form.uppercase())) {
                    val found = leaks("$honest\nchip settings: $planted", WitnessTestSupport.chip(profile), personal(profile))
                    assertTrue("$profile: the key $planted would pass: $found", found.any { it.startsWith("something personal") && it.endsWith(form, ignoreCase = true) })
                }
            }
        }
    }

    @Test
    fun anUnusualExponentIsNotQuoted() {
        // An exponent other than 3 or 65537 is rare enough to point at one chip.
        val chip = WitnessTestSupport.chip("rsa_aa")
        val modulus = (SignerKey.fromDg15(chip.dg15!!) as SignerKey.Rsa).modulus
        val key = SubjectPublicKeyInfo(AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE), RSAPublicKey(modulus, BigInteger.valueOf(17))).encoded
        val dg15 = byteArrayOf(0x6F, 0x81.toByte(), key.size.toByte()) + key
        val text = TechnicalDetails.of(ChipData(chip.com, chip.sod, chip.dg1, dg15, chip.access, chip.activeAuth), "1")
        assertTrue(text, text.endsWith("chip key: RSA (1.2.840.113549.1.1.1), 1024 bits, exponent other"))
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
