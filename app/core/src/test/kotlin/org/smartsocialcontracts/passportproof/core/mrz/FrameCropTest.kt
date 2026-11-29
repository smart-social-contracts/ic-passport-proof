package org.smartsocialcontracts.passportproof.core.mrz

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class FrameCropTest {
    /** A 4 x 2 frame whose pixel values are their positions: row 0 is 0 1 2 3, row 1 is 4 5 6 7. */
    private val frame = ByteArray(8) { it.toByte() }

    private fun whole(rotation: Int) = FrameCrop.band(frame, 4, 4, 2, rotation, 1.0, 1.0)

    @Test
    fun noRotationKeepsTheFrame() {
        val image = whole(0)
        assertEquals(4, image.width)
        assertEquals(2, image.height)
        assertArrayEquals(frame, image.pixels)
    }

    @Test
    fun rotatingNinetyDegreesClockwiseTurnsTheLeftColumnIntoTheTopRowReversed() {
        // Turning   0 1 2 3     clockwise by 90 degrees gives   4 0
        //           4 5 6 7                                     5 1
        //                                                       6 2
        //                                                       7 3
        val image = whole(90)
        assertEquals(2, image.width)
        assertEquals(4, image.height)
        assertArrayEquals(byteArrayOf(4, 0, 5, 1, 6, 2, 7, 3), image.pixels)
    }

    @Test
    fun rotatingAHundredEightyAndTwoSeventy() {
        assertArrayEquals(byteArrayOf(7, 6, 5, 4, 3, 2, 1, 0), whole(180).pixels)
        // 270 clockwise: 3 7 / 2 6 / 1 5 / 0 4
        val image = whole(270)
        assertEquals(2, image.width)
        assertArrayEquals(byteArrayOf(3, 7, 2, 6, 1, 5, 0, 4), image.pixels)
    }

    @Test
    fun rowPaddingIsSkippedAndTheBandIsCentred() {
        // A 6 x 4 frame with 2 bytes of padding per row; values are 10 * row + column.
        val stride = 8
        val padded = ByteArray(stride * 4) { 99 }
        for (y in 0 until 4) for (x in 0 until 6) padded[y * stride + x] = (10 * y + x).toByte()
        val image = FrameCrop.band(padded, stride, 6, 4, 0, bandWidthFraction = 0.67, bandHeightFraction = 0.5)
        assertEquals(4, image.width)
        assertEquals(2, image.height)
        // Columns 1 to 4, rows 1 to 2.
        assertArrayEquals(byteArrayOf(11, 12, 13, 14, 21, 22, 23, 24), image.pixels)
    }

    @Test
    fun badInputIsRejected() {
        assertThrows(IllegalArgumentException::class.java) { FrameCrop.band(frame, 4, 4, 2, 45) }
        assertThrows(IllegalArgumentException::class.java) { FrameCrop.band(ByteArray(3), 4, 4, 2, 0) }
        assertThrows(IllegalArgumentException::class.java) { GrayImage(2, 2, ByteArray(3)) }
    }
}
