package org.smartsocialcontracts.passportproof.core.chip

import org.jmrtd.BACKey
import org.jmrtd.PACEKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.ic.toHex
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey

/**
 * The key that is kept in place of the number and the dates must be exactly what JMRTD derives from them, for PACE
 * and for BAC, or a document opened with a kept key would be refused by the chip.
 */
class ChipAccessKeyTest {
    /** The specimen of ICAO Doc 9303 part 11, appendix D: MRZ_information "L898902C<369080619406236". */
    private val icao = MrzKey.fromFields("L898902C", "690806", "940623", "3", "1", "6")

    @Test
    fun theSeedIsTheOneInIcaosWorkedExample() {
        val key = icao.accessKey()
        assertEquals("239AB9CB282DAF66231DC5A4DF6BFBAE", key.mrzPassword.copyOf(16).toHex().uppercase())
        assertEquals("PACE uses all of SHA-1, 20 bytes", 20, key.mrzPassword.size)
    }

    @Test
    fun paceFromTheKeyIsWhatJmrtdMakesFromTheFields() {
        val fields = BACKey("L898902C<", "690806", "940623")
        assertEquals(PACEKeySpec.createMRZKey(fields), icao.accessKey().paceSpec())
        assertArrayEquals(PACEKeySpec.createMRZKey(fields).key, icao.accessKey().paceSpec().key)
    }

    @Test
    fun bacFromTheKeyIsWhatJmrtdMakesFromTheFields() {
        // doBAC takes whatever AccessKeySpec.getKey() returns as K_seed.
        assertArrayEquals(BACKey("L898902C<", "690806", "940623").key, icao.accessKey().bacSpec().key)
        assertEquals(16, icao.accessKey().bacSpec().key.size)
    }

    @Test
    fun aShortDocumentNumberIsPaddedLikeInTheZone() {
        val typed = MrzKey.fromFields(" ab123 ", "740812", "120415")
        assertArrayEquals(BACKey("AB123<<<<", "740812", "120415").key, typed.accessKey().bacSpec().key)
        assertEquals(PACEKeySpec.createMRZKey(BACKey("AB123<<<<", "740812", "120415")), typed.accessKey().paceSpec())
    }

    @Test
    fun theCanOfAnIdCardIsWhatPaceUsesAndBacStillGetsTheSeed() {
        val withCan = MrzKey.fromFields("D23145890", "740812", "120415", can = "123456").accessKey()
        assertEquals(PACEKeySpec.createCANKey("123456"), withCan.paceSpec())
        assertArrayEquals(BACKey("D23145890", "740812", "120415").key, withCan.bacSpec().key)
        assertNotEquals(withCan, MrzKey.fromFields("D23145890", "740812", "120415").accessKey())
    }

    @Test
    fun aKeyIsComparedByWhatItIsNotByWhereItCameFrom() {
        assertEquals(icao.accessKey(), MrzKey.fromFields("l898902c", "690806", "940623").accessKey())
        assertEquals(icao.accessKey().hashCode(), icao.accessKey().hashCode())
        assertNotEquals(icao.accessKey(), MrzKey.fromFields("L898902C", "690806", "940624").accessKey())
    }

    @Test
    fun aKeyOfTheWrongShapeIsRefused() {
        assertThrows(IllegalArgumentException::class.java) { ChipAccessKey(ByteArray(16), null) }
        assertThrows(IllegalArgumentException::class.java) { ChipAccessKey(ByteArray(20), "12345") }
        assertTrue(ChipAccessKey(ByteArray(20), "000000").can == "000000")
    }
}
