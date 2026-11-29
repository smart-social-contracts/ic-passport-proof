package org.smartsocialcontracts.passportproof.core.photo

enum class FaceImageFormat { JPEG, JPEG2000 }

/**
 * The face picture inside an EF.DG2 file, as the chip stores it: a JPEG file, or a JPEG 2000 file or bare codestream.
 * Nothing is decoded here, and nothing of what surrounds the picture is kept.
 *
 * DG2 is a BER structure (ICAO Doc 9303 part 10): the template 75 holds 7F61, which holds the number of pictures and
 * one 7F60 per picture, whose data block 5F2E (or 7F2E) is a facial image record: ISO/IEC 19794-5 (a header, a block of
 * facts about the face and the picture) or the newer ISO/IEC 39794-5 (ASN.1). The picture is the last thing in either, so
 * what is looked for is its file signature inside the data block, not a field of one of the two layouts.
 */
class FaceImage(val format: FaceImageFormat, val bytes: ByteArray) {
    companion object {
        private val JPEG = intArrayOf(0xFF, 0xD8, 0xFF)
        private val JP2_FILE = intArrayOf(0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A, 0x87, 0x0A)
        private val J2K_CODESTREAM = intArrayOf(0xFF, 0x4F, 0xFF, 0x51)

        /** Template tags that hold the data block, and the data block's own two tags. */
        private val TEMPLATES = setOf(0x75, 0x7F61, 0x7F60)
        private val DATA_BLOCKS = setOf(0x5F2E, 0x7F2E)
        private const val MAX_DEPTH = 4

        /** The first picture in [dg2], or null if it holds none this app reads (a file with no picture, or a format that is not JPEG or JPEG 2000). */
        fun of(dg2: ByteArray): FaceImage? {
            val block = dataBlock(dg2, 0, dg2.size, 0) ?: return null
            val found = listOf(
                find(dg2, block, JPEG, FaceImageFormat.JPEG),
                find(dg2, block, JP2_FILE, FaceImageFormat.JPEG2000),
                find(dg2, block, J2K_CODESTREAM, FaceImageFormat.JPEG2000),
            ).filterNotNull().minByOrNull { it.first } ?: return null
            return FaceImage(found.second, dg2.copyOfRange(found.first, block.last + 1))
        }

        private fun find(data: ByteArray, range: IntRange, signature: IntArray, format: FaceImageFormat): Pair<Int, FaceImageFormat>? {
            for (start in range.first..range.last - signature.size + 1) {
                if (signature.indices.all { (data[start + it].toInt() and 0xFF) == signature[it] }) return start to format
            }
            return null
        }

        /** The value of the first data block found in the elements of [start, end), looking inside the templates. */
        private fun dataBlock(data: ByteArray, start: Int, end: Int, depth: Int): IntRange? {
            var offset = start
            while (offset < end) {
                val element = Element.at(data, offset, end) ?: return null
                when {
                    element.tag in DATA_BLOCKS -> return element.valueStart until element.valueEnd
                    element.tag in TEMPLATES && depth < MAX_DEPTH ->
                        dataBlock(data, element.valueStart, element.valueEnd, depth + 1)?.let { return it }
                }
                offset = element.valueEnd
            }
            return null
        }
    }

    /** One BER element: its tag (one or two bytes, as a number) and where its value is. */
    private class Element(val tag: Int, val valueStart: Int, val valueEnd: Int) {
        companion object {
            /** Null for anything that is not a well formed element inside [offset, end). */
            fun at(data: ByteArray, offset: Int, end: Int): Element? {
                var at = offset
                if (at >= end) return null
                var tag = data[at++].toInt() and 0xFF
                if (tag and 0x1F == 0x1F) {
                    if (at >= end) return null
                    tag = tag shl 8 or (data[at++].toInt() and 0xFF)
                }
                if (at >= end) return null
                var length = data[at++].toInt() and 0xFF
                if (length and 0x80 != 0) {
                    val octets = length and 0x7F
                    if (octets !in 1..3 || at + octets > end) return null
                    length = 0
                    repeat(octets) { length = length shl 8 or (data[at++].toInt() and 0xFF) }
                }
                if (length > end - at) return null
                return Element(tag, at, at + length)
            }
        }
    }
}
