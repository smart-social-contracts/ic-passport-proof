package org.smartsocialcontracts.passportproof.core.photo

/**
 * What size the photo is kept at, and how it is got there. A passport's picture is about 413 x 531 pixels and 15 to 60 KB.
 * What the phone keeps is a JPEG of at most [MAX_WIDTH] x [MAX_HEIGHT] pixels (a portrait, 3:4), a few kilobytes: the list
 * shows it about 54 dp wide and the document's own screen about twice that, which is what this size fills sharply on a
 * phone, and a larger picture would keep more of a face than any screen of the app can show. It is made by decoding the
 * picture, scaling it down and encoding it again, so nothing of the original file, its metadata included, is kept.
 */
object Thumbnail {
    const val MAX_WIDTH = 144
    const val MAX_HEIGHT = 192
    const val JPEG_QUALITY = 80

    /** The pictures on chips are 0.2 to 0.5 megapixels; a header that promises more than this is not read. */
    const val MAX_PIXELS = 2_000_000

    /** The size of a [width] x [height] picture fitted into the box, keeping its shape and never enlarging it. */
    fun fit(width: Int, height: Int): Pair<Int, Int> {
        require(width > 0 && height > 0) { "An empty picture" }
        if (width <= MAX_WIDTH && height <= MAX_HEIGHT) return width to height
        return if (width.toLong() * MAX_HEIGHT > height.toLong() * MAX_WIDTH) {
            MAX_WIDTH to maxOf(1, Math.round(height * MAX_WIDTH / width.toDouble()).toInt())
        } else {
            maxOf(1, Math.round(width * MAX_HEIGHT / height.toDouble()).toInt()) to MAX_HEIGHT
        }
    }

    /**
     * By how much (a power of two) a decoder may shrink the picture while it decodes, so that the result is still at
     * least as large as [fit] says: this is what keeps the memory small. The JPEG 2000 decoder
     * (app/openjpeg/src/main/cpp/jpeg2000.c) follows the same rule, and the host test checks that it does.
     */
    fun sampleSize(width: Int, height: Int): Int {
        var sample = 1
        while (MAX_WIDTH.toLong() * sample * 2 <= width || MAX_HEIGHT.toLong() * sample * 2 <= height) sample *= 2
        return sample
    }
}
