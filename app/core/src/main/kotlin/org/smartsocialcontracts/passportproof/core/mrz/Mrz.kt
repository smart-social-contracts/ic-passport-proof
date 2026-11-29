package org.smartsocialcontracts.passportproof.core.mrz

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

class MrzException(message: String) : Exception(message)

/**
 * What opens the chip: the three fields of the machine readable zone (BAC and PACE with the MRZ), or the CAN printed
 * on some ID cards (PACE with the CAN). Dates are YYMMDD as printed. Nothing here is stored (R1).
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
            if (!number.matches(Regex("[A-Z0-9<]{1,9}"))) throw MrzException("The document number has 1 to 9 letters and digits.")
            val birth = date(birthDate, "date of birth")
            val expiry = date(expiryDate, "expiry date")
            verify("document number", number.padEnd(9, '<'), documentNumberCheck)
            verify("date of birth", birth, birthDateCheck)
            verify("expiry date", expiry, expiryDateCheck)
            val canDigits = can.trim()
            if (canDigits.isNotEmpty() && !canDigits.matches(Regex("\\d{6}"))) throw MrzException("The CAN has 6 digits.")
            return MrzKey(number, birth, expiry, canDigits.ifEmpty { null })
        }

        private fun date(text: String, what: String): String {
            val digits = text.trim()
            if (!digits.matches(Regex("\\d{6}"))) throw MrzException("The $what is six digits, YYMMDD, as printed in the zone.")
            val month = digits.substring(2, 4).toInt()
            val day = digits.substring(4, 6).toInt()
            if (month !in 1..12 || day !in 1..31) throw MrzException("The $what is not a valid date.")
            return digits
        }

        private fun verify(what: String, field: String, typed: String) {
            val digit = typed.trim()
            if (digit.isEmpty()) return
            if (digit != CheckDigit.of(field).toString()) throw MrzException("The check digit of the $what does not match. Check what you typed.")
        }
    }

    /** The check digit to show next to a field so the user can compare it with the printed one. */
    fun checkDigits() = Triple(CheckDigit.of(documentNumber.padEnd(9, '<')), CheckDigit.of(birthDate), CheckDigit.of(expiryDate))
}
