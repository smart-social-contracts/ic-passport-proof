package org.smartsocialcontracts.passportproof.core.qr

import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/**
 * Reads a QR code from a camera frame with ZXing's decoder (pure Java, no network, no native code). The frame lives in
 * memory only. What the code says is text like any other: the caller parses it as a request link or ignores it.
 */
object QrCode {
    private val hints = mapOf(DecodeHintType.TRY_HARDER to true)

    /**
     * The text of the QR code in a frame's brightness plane ([luma], rows of [rowStride] bytes, [width] by [height]
     * pixels), or null if there is none that can be read. The code may be turned any way.
     */
    fun read(luma: ByteArray, rowStride: Int, width: Int, height: Int): String? {
        return try {
            val source = PlanarYUVLuminanceSource(luma, rowStride, height, 0, 0, width, height, false)
            QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)), hints).text
        } catch (e: ReaderException) {
            null
        } catch (e: RuntimeException) {
            // A frame that trips the decoder (or is smaller than it says) is a frame without a code: the next one comes in half a second.
            null
        }
    }
}
