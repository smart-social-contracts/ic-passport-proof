package org.smartsocialcontracts.passportproof.core.mrz

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.Random

class MrzTextTest {
    // The ICAO specimens (fictional "Anna Maria Eriksson").
    private val td3 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408122F1204159ZE184226B<<<<<10"
    private val td2 = "I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<\nD231458907UTO7408122F1204159<<<<<<<6"
    private val td1 = "I<UTOD231458907<<<<<<<<<<<<<<<\n7408122F1204159UTO<<<<<<<<<<<6\nERIKSSON<<ANNA<MARIA<<<<<<<<<<"

    private fun assertKey(key: MrzKey?, number: String) {
        assertNotNull(key)
        assertEquals(number, key!!.documentNumber)
        assertEquals("740812", key.birthDate)
        assertEquals("120415", key.expiryDate)
    }

    @Test
    fun readsACleanZoneOfEveryLayout() {
        assertKey(MrzText.find(td3), "L898902C3")
        assertKey(MrzText.find(td2), "D23145890")
        assertKey(MrzText.find(td1), "D23145890")
    }

    @Test
    fun ignoresTextAroundTheZone() {
        val noisy = "REPUBLIC OF UTOPIA\nPASSPORT\n\n  $td3\n\nsome other words 12345"
        assertKey(MrzText.find(noisy), "L898902C3")
    }

    @Test
    fun correctsLettersThatStandForDigitsAndFillersReadAsLetters() {
        // O for 0, I for 1, S for 5, B for 8 in the digit positions; the name line and the personal number read '<' as K.
        val line1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<".replace('<', 'K')
        val line2 = "L898902C36UTO74O8I22F12O4I59ZE184226BKKKKK10"
        assertKey(MrzText.find("$line1\n$line2"), "L898902C3")
        // Lowercase, spaces and stray symbols inside the line.
        assertKey(MrzText.find("l898902c36 uto 7408122f 1204159 ze184226b<<<<<10 |"), "L898902C3")
    }

    @Test
    fun aCleanZoneNeedsNoCorrection() {
        // Even a letter that could stand for a digit stays a letter in the document number.
        assertEquals("L898902C3", MrzText.find(td3)!!.documentNumber)
    }

    @Test
    fun refusesWhatDoesNotPassItsCheckDigits() {
        val wrongNumber = td3.replace("L898902C36", "L898903C36")
        val wrongBirth = td3.replace("7408122F", "7408132F")
        val wrongExpiry = td3.replace("1204159", "1204158")
        for (text in listOf(wrongNumber, wrongBirth, wrongExpiry, "", "hello world", "P<UTOERIKSSON<<ANNA<MARIA")) {
            assertNull(text, MrzText.find(text))
        }
    }

    @Test
    fun randomTextHasNoZone() {
        val random = Random(42)
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<"
        repeat(2000) {
            val text = (0 until 3).joinToString("\n") { String(CharArray(44) { alphabet[random.nextInt(alphabet.length)] }) }
            assertNull(text, MrzText.find(text))
        }
    }

    @Test
    fun theScannerNeedsTheSameKeyTwiceInARow() {
        val scanner = MrzScanner()
        assertNull(scanner.accept(td3))
        assertNull("another key resets", scanner.accept(td2))
        assertKey(scanner.accept(td2), "D23145890")
        assertNull("no key resets", scanner.accept("blur"))
        assertNull(scanner.accept(td2))
        assertKey(scanner.accept(td2), "D23145890")
    }
}
