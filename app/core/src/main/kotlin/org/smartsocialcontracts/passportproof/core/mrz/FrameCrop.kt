package org.smartsocialcontracts.passportproof.core.mrz

/** An 8-bit grey image, row by row without padding. */
class GrayImage(val width: Int, val height: Int, val pixels: ByteArray) {
    init {
        require(pixels.size == width * height) { "Pixels do not fill $width x $height" }
    }
}

/**
 * Cuts the band of a camera frame in which the machine readable zone is expected, upright, as the grey image OCR reads.
 * The camera's frame is in the sensor's orientation; [rotation] is how many degrees clockwise it must be turned to stand
 * upright on the screen: `(sensor orientation - display rotation + 360) % 360` for a back camera.
 */
object FrameCrop {
    /**
     * [luma] is the frame's Y plane with [rowStride] bytes per row, [width] x [height] pixels. The band is
     * [bandWidthFraction] of the upright width and [bandHeightFraction] of the upright height, centred.
     */
    fun band(
        luma: ByteArray,
        rowStride: Int,
        width: Int,
        height: Int,
        rotation: Int,
        bandWidthFraction: Double = 0.92,
        bandHeightFraction: Double = 0.40,
    ): GrayImage {
        require(rotation in listOf(0, 90, 180, 270)) { "Rotation is a multiple of 90 degrees" }
        require(rowStride >= width && luma.size >= rowStride * (height - 1) + width) { "The frame is smaller than it says" }
        val uprightWidth = if (rotation % 180 == 0) width else height
        val uprightHeight = if (rotation % 180 == 0) height else width
        val bandWidth = (uprightWidth * bandWidthFraction).toInt().coerceAtLeast(1)
        val bandHeight = (uprightHeight * bandHeightFraction).toInt().coerceAtLeast(1)
        val left = (uprightWidth - bandWidth) / 2
        val top = (uprightHeight - bandHeight) / 2
        val out = ByteArray(bandWidth * bandHeight)
        for (y in 0 until bandHeight) {
            for (x in 0 until bandWidth) {
                val ux = left + x
                val uy = top + y
                // Where this upright pixel comes from in the frame.
                val (sx, sy) = when (rotation) {
                    0 -> ux to uy
                    90 -> uy to height - 1 - ux
                    180 -> width - 1 - ux to height - 1 - uy
                    else -> width - 1 - uy to ux
                }
                out[y * bandWidth + x] = luma[sy * rowStride + sx]
            }
        }
        return GrayImage(bandWidth, bandHeight, out)
    }
}
