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
            else -> throw MrzException("An MRZ has two lines of 44 or 36 characters (passport, residence permit) or three lines of 30 (ID card).")
        }
    }

    /** A passport: the second of two lines of 44 characters. */
    private fun td3(line: String): MrzKey {
        verify(line.substring(0, 9), line[9], "document number")
        verify(line.substring(13, 19), line[19], "date of birth")
        verify(line.substring(21, 27), line[27], "expiry date")
        verify(line.substring(28, 42), line[42], "personal number", blankAllowed = true)
        verify(line.substring(0, 10) + line.substring(13, 20) + line.substring(21, 43), line[43], "line as a whole")
        return MrzKey.fromFields(line.substring(0, 9), line.substring(13, 19), line.substring(21, 27))
    }

    /** A residence permit or small ID card: the second of two lines of 36 characters. */
    private fun td2(line: String): MrzKey {
        verify(line.substring(0, 9), line[9], "document number")
        verify(line.substring(13, 19), line[19], "date of birth")
        verify(line.substring(21, 27), line[27], "expiry date")
        verify(line.substring(0, 10) + line.substring(13, 20) + line.substring(21, 35), line[35], "line as a whole")
        return MrzKey.fromFields(line.substring(0, 9), line.substring(13, 19), line.substring(21, 27))
    }

    /** An ID card: three lines of 30 characters; the number is on the first, the dates on the second. */
    private fun td1(first: String, second: String): MrzKey {
        if (first[14] == '<') throw MrzException("Document numbers longer than nine characters are not supported yet.")
        verify(first.substring(5, 14), first[14], "document number")
        verify(second.substring(0, 6), second[6], "date of birth")
        verify(second.substring(8, 14), second[14], "expiry date")
        val covered = first.substring(5, 30) + second.substring(0, 7) + second.substring(8, 15) + second.substring(18, 29)
        verify(covered, second[29], "lines as a whole")
        return MrzKey.fromFields(first.substring(5, 14), second.substring(0, 6), second.substring(8, 14))
    }

    private fun verify(field: String, digit: Char, what: String, blankAllowed: Boolean = false) {
        if (blankAllowed && digit == '<' && field.all { it == '<' }) return
        if (digit != '0' + CheckDigit.of(field)) {
            throw MrzException("The check digit of the $what does not match. Check the characters you typed.")
        }
    }
}
