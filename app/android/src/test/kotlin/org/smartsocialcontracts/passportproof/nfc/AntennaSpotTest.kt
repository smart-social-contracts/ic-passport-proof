package org.smartsocialcontracts.passportproof.nfc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class AntennaSpotTest {
    @Test
    fun theSpotIsWhereThePhoneSaysAsAShareOfItsSize() {
        val spot = AntennaSpot.of(deviceWidthMm = 70, deviceHeightMm = 150, antennaXMm = 35, antennaYMm = 30)!!
        assertEquals(0.5f, spot.x, 0.001f)
        assertEquals(0.2f, spot.y, 0.001f)
        assertEquals(70f / 150f, spot.aspect, 0.001f)
        assertEquals(AntennaSpot.Part.TOP, spot.part)
        assertEquals(AntennaSpot.Part.MIDDLE, AntennaSpot.of(70, 150, 35, 75)!!.part)
        assertEquals(AntennaSpot.Part.BOTTOM, AntennaSpot.of(70, 150, 35, 120)!!.part)
    }

    @Test
    fun aPhoneThatDoesNotSayGetsTheGeneralDrawing() {
        assertNull("no size reported", AntennaSpot.of(0, 0, 35, 30))
        assertNull("a place outside the phone", AntennaSpot.of(70, 150, 90, 30))
        assertNull(AntennaSpot.of(70, 150, 35, -4))
    }
}
