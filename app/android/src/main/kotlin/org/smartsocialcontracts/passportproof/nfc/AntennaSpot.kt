package org.smartsocialcontracts.passportproof.nfc

/**
 * Where a phone's NFC antenna is, for the drawing that shows where to hold the passport: [x] and [y] as fractions of the
 * phone's width and height, from the top left as the user faces the screen, and [aspect], the phone's width over its
 * height.
 */
data class AntennaSpot(val x: Float, val y: Float, val aspect: Float) {
    /** Which third of the phone's height the antenna is in. */
    enum class Part { TOP, MIDDLE, BOTTOM }

    val part: Part
        get() = when {
            y < 1f / 3 -> Part.TOP
            y > 2f / 3 -> Part.BOTTOM
            else -> Part.MIDDLE
        }

    companion object {
        /**
         * The spot from what Android reports (NfcAntennaInfo, API 34): the device's size and the antenna's place, in
         * millimetres from the top left. Null when the phone does not say, which many do not: a size of zero, or a place
         * outside the device.
         */
        fun of(deviceWidthMm: Int, deviceHeightMm: Int, antennaXMm: Int, antennaYMm: Int): AntennaSpot? {
            if (deviceWidthMm <= 0 || deviceHeightMm <= 0) return null
            if (antennaXMm !in 0..deviceWidthMm || antennaYMm !in 0..deviceHeightMm) return null
            return AntennaSpot(antennaXMm.toFloat() / deviceWidthMm, antennaYMm.toFloat() / deviceHeightMm, deviceWidthMm.toFloat() / deviceHeightMm)
        }
    }
}
