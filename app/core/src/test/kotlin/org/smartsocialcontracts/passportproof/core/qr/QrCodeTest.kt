package org.smartsocialcontracts.passportproof.core.qr

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.protocol.RequestRef

class QrCodeTest {
    private val link = "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=42"

    /** A camera frame's brightness plane showing the code for [text]: grey paper, a margin, and rows wider than the picture. */
    private class Frame(text: String, turns: Int, val width: Int = 480, val height: Int = 360, val rowStride: Int = 512) {
        val luma = ByteArray(rowStride * height) { 0xC0.toByte() }

        init {
            val size = 240
            val code = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size)
            for (y in 0 until size) for (x in 0 until size) {
                // Turned by quarter turns, as a phone held any way round sees it.
                val (u, v) = when (turns % 4) {
                    0 -> x to y
                    1 -> size - 1 - y to x
                    2 -> size - 1 - x to size - 1 - y
                    else -> y to size - 1 - x
                }
                if (code[x, y]) luma[(60 + v) * rowStride + 120 + u] = 0x10
            }
        }
    }

    @Test
    fun readsARequestLinkFromAFrameHoweverThePhoneIsHeld() {
        for (turns in 0..3) {
            val frame = Frame(link, turns)
            val text = QrCode.read(frame.luma, frame.rowStride, frame.width, frame.height)
            assertEquals("turned $turns quarter turns", link, text)
            val ref = RequestRef.parse(text!!)
            assertNotNull(ref)
            assertEquals(42L, ref!!.requestId)
        }
    }

    @Test
    fun aFrameWithoutACodeGivesNothing() {
        assertNull(QrCode.read(ByteArray(512 * 360) { (it * 31 % 251).toByte() }, 512, 480, 360))
        assertNull(QrCode.read(ByteArray(512 * 360) { 0x80.toByte() }, 512, 480, 360))
    }

    @Test
    fun whatACodeSaysIsOnlyTextUntilItParsesAsARequestLink() {
        val frame = Frame("https://example.org/not-a-request", 0)
        val text = QrCode.read(frame.luma, frame.rowStride, frame.width, frame.height)
        assertEquals("https://example.org/not-a-request", text)
        assertNull(RequestRef.parse(text!!))
    }
}
