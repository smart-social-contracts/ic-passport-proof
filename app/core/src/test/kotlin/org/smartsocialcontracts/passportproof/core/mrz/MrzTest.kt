package org.smartsocialcontracts.passportproof.core.mrz

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/** The specimens of ICAO Doc 9303 (fictional person "Anna Maria Eriksson" of "Utopia"). */
class MrzTest {
    private val td3 = listOf("P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<", "L898902C36UTO7408122F1204159ZE184226B<<<<<10")
    private val td2 = listOf("I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<", "D231458907UTO7408122F1204159<<<<<<<6")
    private val td1 = listOf("I<UTOD231458907<<<<<<<<<<<<<<<", "7408122F1204159UTO<<<<<<<<<<<6", "ERIKSSON<<ANNA<MARIA<<<<<<<<<<")

    @Test
    fun checkDigitsFollowTheSpecification() {
        assertEquals(6, CheckDigit.of("L898902C3"))
        assertEquals(2, CheckDigit.of("740812"))
        assertEquals(9, CheckDigit.of("120415"))
        assertEquals(3, CheckDigit.of("520727")) // ICAO 9303 part 3 example
    }

    @Test
    fun parsesAPassportLine() {
        val key = MrzParser.parse(td3)
        assertEquals("L898902C3", key.documentNumber)
        assertEquals("740812", key.birthDate)
        assertEquals("120415", key.expiryDate)
        assertNull(key.can)
    }

    @Test
    fun parsesTwoLineAndThreeLineCards() {
        assertEquals("D23145890", MrzParser.parse(td2).documentNumber)
        val card = MrzParser.parse(td1)
        assertEquals("D23145890", card.documentNumber)
        assertEquals("740812", card.birthDate)
        assertEquals("120415", card.expiryDate)
    }

    @Test
    fun rejectsATypoAnywhereInTheLine() {
        val line = td3[1]
        for (i in listOf(0, 4, 9, 13, 18, 19, 21, 26, 27, 30, 42, 43)) {
            val flipped = line.toCharArray().also { it[i] = if (it[i] == '7') '8' else '7' }.concatToString()
            assertThrows("position $i", MrzException::class.java) { MrzParser.parse(listOf(td3[0], flipped)) }
        }
    }

    @Test
    fun rejectsWrongShapes() {
        assertThrows(MrzException::class.java) { MrzParser.parse(listOf(td3[1])) }
        assertThrows(MrzException::class.java) { MrzParser.parse(listOf(td3[0], td3[1].dropLast(1))) }
        assertThrows(MrzException::class.java) { MrzParser.parse(emptyList()) }
    }

    @Test
    fun manualFieldsAreValidated() {
        val key = MrzKey.fromFields(" l898902c3 ", "740812", "120415", "6", "2", "9", can = "123456")
        assertEquals("L898902C3", key.documentNumber)
        assertEquals("123456", key.can)
        assertEquals(Triple(6, 2, 9), key.checkDigits())
        // Short numbers are padded with '<' before the check digit is computed.
        assertEquals(Triple(CheckDigit.of("AB123<<<<"), 2, 9), MrzKey.fromFields("AB123", "740812", "120415").checkDigits())
    }

    @Test
    fun manualFieldsRejectMistakes() {
        val bad = listOf(
            { MrzKey.fromFields("", "740812", "120415") },
            { MrzKey.fromFields("L898902C3X", "740812", "120415") },
            { MrzKey.fromFields("L898902C3", "74081", "120415") },
            { MrzKey.fromFields("L898902C3", "741312", "120415") },
            { MrzKey.fromFields("L898902C3", "740812", "120432") },
            { MrzKey.fromFields("L898902C3", "740812", "120415", documentNumberCheck = "5") },
            { MrzKey.fromFields("L898902C3", "740812", "120415", birthDateCheck = "3") },
            { MrzKey.fromFields("L898902C3", "740812", "120415", expiryDateCheck = "0") },
            { MrzKey.fromFields("L898902C3", "740812", "120415", can = "12345") },
        )
        bad.forEachIndexed { i, build -> assertThrows("case $i", MrzException::class.java) { build() } }
    }
}
