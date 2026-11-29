package org.smartsocialcontracts.passportproof.core.mrz

/**
 * Reads the lines of a machine readable zone, as typed by the user or, later, recognised by OCR, and checks every
 * check digit including the overall one. This is the seam for OCR: it only has to produce the text lines.
 * Layouts are those of ICAO Doc 9303 parts 4 to 6.
 */
object MrzParser {
    fun parse(lines: List<String>): MrzKey {
        val clean = lines.map { it.trim().uppercase().replace(' ', '<') }.filter { it.isNotEmpty() }
        return when {
            clean.size == 2 && clean.all { it.length == 44 } -> td3(clean[1])
            clean.size == 2 && clean.all { it.length == 36 } -> td2(clean[1])
            clean.size == 3 && clean.all { it.length == 30 } -> td1(clean[0], clean[1])
            else -> throw MrzException(MrzProblem.ZONE_SHAPE)
        }
    }

    /** A passport: the second of two lines of 44 characters. */
    private fun td3(line: String): MrzKey {
        verify(line.substring(0, 9), line[9], MrzField.DOCUMENT_NUMBER)
        verify(line.substring(13, 19), line[19], MrzField.BIRTH_DATE)
        verify(line.substring(21, 27), line[27], MrzField.EXPIRY_DATE)
        verify(line.substring(28, 42), line[42], MrzField.PERSONAL_NUMBER, blankAllowed = true)
        verify(line.substring(0, 10) + line.substring(13, 20) + line.substring(21, 43), line[43], MrzField.WHOLE_ZONE)
        return MrzKey.fromFields(line.substring(0, 9), line.substring(13, 19), line.substring(21, 27))
    }

    /** A residence permit or small ID card: the second of two lines of 36 characters. */
    private fun td2(line: String): MrzKey {
        verify(line.substring(0, 9), line[9], MrzField.DOCUMENT_NUMBER)
        verify(line.substring(13, 19), line[19], MrzField.BIRTH_DATE)
        verify(line.substring(21, 27), line[27], MrzField.EXPIRY_DATE)
        verify(line.substring(0, 10) + line.substring(13, 20) + line.substring(21, 35), line[35], MrzField.WHOLE_ZONE)
        return MrzKey.fromFields(line.substring(0, 9), line.substring(13, 19), line.substring(21, 27))
    }

    /** An ID card: three lines of 30 characters; the number is on the first, the dates on the second. */
    private fun td1(first: String, second: String): MrzKey {
        if (first[14] == '<') throw MrzException(MrzProblem.LONG_DOCUMENT_NUMBER)
        verify(first.substring(5, 14), first[14], MrzField.DOCUMENT_NUMBER)
        verify(second.substring(0, 6), second[6], MrzField.BIRTH_DATE)
        verify(second.substring(8, 14), second[14], MrzField.EXPIRY_DATE)
        val covered = first.substring(5, 30) + second.substring(0, 7) + second.substring(8, 15) + second.substring(18, 29)
        verify(covered, second[29], MrzField.WHOLE_ZONE)
        return MrzKey.fromFields(first.substring(5, 14), second.substring(0, 6), second.substring(8, 14))
    }

    private fun verify(value: String, digit: Char, field: MrzField, blankAllowed: Boolean = false) {
        if (blankAllowed && digit == '<' && value.all { it == '<' }) return
        if (digit != '0' + CheckDigit.of(value)) throw MrzException(MrzProblem.CHECK_DIGIT, field)
    }
}
