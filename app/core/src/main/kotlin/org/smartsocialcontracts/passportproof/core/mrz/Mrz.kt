package org.smartsocialcontracts.passportproof.core.mrz

import org.smartsocialcontracts.passportproof.core.chip.ChipAccessKey
import java.security.MessageDigest

/** Check digits of ICAO Doc 9303 part 3: weights 7, 3, 1; digits count as themselves, A to Z as 10 to 35, `<` as 0. */
object CheckDigit {
    private val weights = intArrayOf(7, 3, 1)

    fun of(field: String): Int =
        field.foldIndexed(0) { i, sum, c -> sum + value(c) * weights[i % 3] } % 10

    private fun value(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'A'..'Z' -> c - 'A' + 10
        '<' -> 0
        else -> throw IllegalArgumentException("Not an MRZ character: '$c'")
    }
}

/** What is wrong with what was typed or read. The screen has a sentence for each, in every language. */
enum class MrzProblem {
    /** The document number is not 1 to 9 letters and digits. */
    DOCUMENT_NUMBER,
    /** The CAN is not 6 digits. */
    CAN,
    /** A date is not six digits. */
    DATE_FORMAT,
    /** A date has a month or a day that does not exist. */
    DATE_INVALID,
    CHECK_DIGIT,
    /** The zone is not two lines of 44 or 36 characters, or three of 30. */
    ZONE_SHAPE,
    /** An ID card with a document number of more than nine characters. */
    LONG_DOCUMENT_NUMBER,
}

/** The part of the zone a problem is about. */
enum class MrzField { DOCUMENT_NUMBER, BIRTH_DATE, EXPIRY_DATE, PERSONAL_NUMBER, WHOLE_ZONE }

class MrzException(val problem: MrzProblem, val field: MrzField? = null) : Exception(listOfNotNull(problem, field).joinToString(" "))

/**
 * What opens the chip: the three fields of the machine readable zone (BAC and PACE with the MRZ), or the CAN printed
 * on some ID cards (PACE with the CAN). Dates are YYMMDD as printed. Nothing here is stored (R1); at most its
 * [accessKey], and only if the user lets the app.
 */
class MrzKey private constructor(val documentNumber: String, val birthDate: String, val expiryDate: String, val can: String?) {
    companion object {
        /**
         * Builds a key from what the user typed. The check digits are optional: if given, each must match, which catches
         * most typing mistakes before the user holds the document to the phone.
         */
        fun fromFields(
            documentNumber: String,
            birthDate: String,
            expiryDate: String,
            documentNumberCheck: String = "",
            birthDateCheck: String = "",
            expiryDateCheck: String = "",
            can: String = "",
        ): MrzKey {
            val number = documentNumber.trim().uppercase().replace(' ', '<')
            if (!number.matches(Regex("[A-Z0-9<]{1,9}"))) throw MrzException(MrzProblem.DOCUMENT_NUMBER)
            val birth = date(birthDate, MrzField.BIRTH_DATE)
            val expiry = date(expiryDate, MrzField.EXPIRY_DATE)
            verify(MrzField.DOCUMENT_NUMBER, number.padEnd(9, '<'), documentNumberCheck)
            verify(MrzField.BIRTH_DATE, birth, birthDateCheck)
            verify(MrzField.EXPIRY_DATE, expiry, expiryDateCheck)
            val canDigits = can.trim()
            if (canDigits.isNotEmpty() && !canDigits.matches(Regex("\\d{6}"))) throw MrzException(MrzProblem.CAN)
            return MrzKey(number, birth, expiry, canDigits.ifEmpty { null })
        }

        private fun date(text: String, field: MrzField): String {
            val digits = text.trim()
            if (!digits.matches(Regex("\\d{6}"))) throw MrzException(MrzProblem.DATE_FORMAT, field)
            val month = digits.substring(2, 4).toInt()
            val day = digits.substring(4, 6).toInt()
            if (month !in 1..12 || day !in 1..31) throw MrzException(MrzProblem.DATE_INVALID, field)
            return digits
        }

        private fun verify(field: MrzField, value: String, typed: String) {
            val digit = typed.trim()
            if (digit.isEmpty()) return
            if (digit != CheckDigit.of(value).toString()) throw MrzException(MrzProblem.CHECK_DIGIT, field)
        }
    }

    /** What opens the chip, derived from the three fields and the CAN: the form that can be kept in their place. */
    fun accessKey(): ChipAccessKey {
        val (numberCheck, birthCheck, expiryCheck) = checkDigits()
        val information = documentNumber.padEnd(9, '<') + numberCheck + birthDate + birthCheck + expiryDate + expiryCheck
        return ChipAccessKey(MessageDigest.getInstance("SHA-1").digest(information.toByteArray(Charsets.US_ASCII)), can)
    }

    /** The check digit to show next to a field so the user can compare it with the printed one. */
    fun checkDigits() = Triple(CheckDigit.of(documentNumber.padEnd(9, '<')), CheckDigit.of(birthDate), CheckDigit.of(expiryDate))
}
