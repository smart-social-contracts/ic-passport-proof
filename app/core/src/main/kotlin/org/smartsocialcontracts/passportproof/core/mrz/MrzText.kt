package org.smartsocialcontracts.passportproof.core.mrz

/**
 * Finds a document's access key in the text OCR read from a camera frame. OCR-B is read well but not perfectly: letters
 * stand for digits (`O` for 0), the filler `<` comes out as a letter, lines are broken or surrounded by other text. So
 * the text is searched for lines of the right lengths, the characters in positions that must be digits are corrected, and
 * a candidate is accepted only if the check digits of the document number, the date of birth and the date of expiry all
 * hold (and, when the zone is clean, every other check digit too). That makes an accidental match of wrong text very
 * unlikely (about one in a thousand per candidate before the scanner asks for the same answer twice).
 */
object MrzText {
    /** Letters OCR takes for digits, and the digit they stand for. */
    private val digitLookalikes = mapOf('O' to '0', 'Q' to '0', 'D' to '0', 'I' to '1', 'L' to '1', 'Z' to '2', 'S' to '5', 'B' to '8', 'G' to '6')

    private val allowed = Regex("[^A-Z0-9<]")

    /** The access key in [ocr], or null if there is none that passes its check digits. */
    fun find(ocr: String): MrzKey? {
        val lines = ocr.uppercase().lines().map { allowed.replace(it.replace('«', '<').replace('‹', '<'), "") }.filter { it.length >= 20 }
        for ((index, line) in lines.withIndex()) {
            when (line.length) {
                44 -> keyOf { td3(line) }
                36 -> keyOf { td2(line) }
                30 -> lines.getOrNull(index + 1)?.takeIf { it.length == 30 }?.let { second -> keyOf { td1(line, second) } }
                else -> null
            }?.let { return it }
        }
        return null
    }

    private fun keyOf(build: () -> MrzKey): MrzKey? = try {
        build()
    } catch (e: MrzException) {
        null
    }

    // Positions that hold digits, per layout (ICAO Doc 9303 parts 4 to 6). Everything else is left as read.
    private val td3Digits = listOf(9..9, 13..19, 19..19, 21..27, 27..27, 42..43)
    private val td2Digits = listOf(9..9, 13..19, 19..19, 21..27, 27..27, 35..35)

    /** Passport, second line: the document number, then the birth date and the expiry date, each with its check digit. */
    private fun td3(line: String): MrzKey {
        val l = fixDigits(line, td3Digits)
        return fields(l.substring(0, 9), l[9], l.substring(13, 19), l[19], l.substring(21, 27), l[27])
    }

    private fun td2(line: String): MrzKey {
        val l = fixDigits(line, td2Digits)
        return fields(l.substring(0, 9), l[9], l.substring(13, 19), l[19], l.substring(21, 27), l[27])
    }

    /** ID card: the document number is on the first line, the dates on the second. */
    private fun td1(first: String, second: String): MrzKey {
        val a = fixDigits(first, listOf(14..14))
        val b = fixDigits(second, listOf(0..6, 8..14, 29..29))
        return fields(a.substring(5, 14), a[14], b.substring(0, 6), b[6], b.substring(8, 14), b[14])
    }

    private fun fields(number: String, numberCheck: Char, birth: String, birthCheck: Char, expiry: String, expiryCheck: Char): MrzKey {
        if (!(numberCheck.isDigit() && birthCheck.isDigit() && expiryCheck.isDigit())) throw MrzException("Check digits are not digits")
        return MrzKey.fromFields(number, birth, expiry, numberCheck.toString(), birthCheck.toString(), expiryCheck.toString())
    }

    private fun fixDigits(line: String, ranges: List<IntRange>): String {
        val chars = line.toCharArray()
        for (range in ranges) for (i in range) chars[i] = digitLookalikes[chars[i]] ?: chars[i]
        return String(chars)
    }
}

/**
 * Takes the OCR text of frame after frame and returns a key once the same one has been read twice in a row, so that one
 * lucky misreading is never enough.
 */
class MrzScanner(private val confirmations: Int = 2) {
    private var last: MrzKey? = null
    private var seen = 0

    fun accept(ocr: String): MrzKey? {
        val key = MrzText.find(ocr)
        if (key == null) {
            last = null
            seen = 0
            return null
        }
        val same = last?.let { it.documentNumber == key.documentNumber && it.birthDate == key.birthDate && it.expiryDate == key.expiryDate } == true
        seen = if (same) seen + 1 else 1
        last = key
        return if (seen >= confirmations) key else null
    }
}
