package org.smartsocialcontracts.passportproof.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.policy.Project
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import kotlin.math.pow

/**
 * The palette is whites, blacks and greys, and what is written or drawn in it can be read: text at 4.5:1 against its
 * background and the edges of controls at 3:1 (WCAG 2.1, 1.4.3 and 1.4.11), in the light theme and in the dark one.
 */
class PaletteTest {
    private val res = File(Project.appDir, "android/src/main/res")

    /** The colours of a values folder, as ARGB. */
    private fun colours(folder: String): Map<String, Long> {
        val nodes = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(File(res, "$folder/colors.xml")).getElementsByTagName("color")
        return (0 until nodes.length).associate { i ->
            val node = nodes.item(i) as org.w3c.dom.Element
            val hex = node.textContent.trim().removePrefix("#")
            node.getAttribute("name") to (if (hex.length == 6) "FF$hex" else hex).toLong(16)
        }
    }

    private val light = colours("values")
    private val dark = light + colours("values-night")

    private fun channel(colour: Long, shift: Int) = (colour shr shift and 0xFF).toInt()

    /** [colour] as it looks on [background]: the same if it is solid, mixed with the background if it lets it through. */
    private fun over(colour: Long, background: Long): Long {
        val alpha = channel(colour, 24) / 255.0
        fun mix(shift: Int) = (channel(colour, shift) * alpha + channel(background, shift) * (1 - alpha)).toLong() shl shift
        return 0xFF000000 or mix(16) or mix(8) or mix(0)
    }

    private fun luminance(colour: Long): Double {
        fun linear(shift: Int) = (channel(colour, shift) / 255.0).let { if (it <= 0.03928) it / 12.92 else ((it + 0.055) / 1.055).pow(2.4) }
        return 0.2126 * linear(16) + 0.7152 * linear(8) + 0.0722 * linear(0)
    }

    private fun contrast(a: Long, b: Long): Double {
        val (lighter, darker) = listOf(luminance(a), luminance(b)).sortedDescending()
        return (lighter + 0.05) / (darker + 0.05)
    }

    @Test
    fun everyColourIsAGrey() {
        for ((theme, palette) in listOf("light" to light, "dark" to dark)) for ((name, colour) in palette) {
            assertTrue("$name in the $theme theme has a hue", channel(colour, 16) == channel(colour, 8) && channel(colour, 8) == channel(colour, 0))
        }
    }

    @Test
    fun theDarkThemeGivesEveryRoleItsOwnColour() {
        val themed = light.keys.filterNot { it.startsWith("camera_") }.toSet()
        assertEquals(themed, colours("values-night").keys)
    }

    @Test
    fun textCanBeReadOnEveryBackgroundItIsPutOn() {
        val text = listOf("ink" to "paper", "ink" to "surface", "ink_soft" to "paper", "ink_soft" to "surface", "on_ink" to "ink")
        for ((theme, palette) in listOf("light" to light, "dark" to dark)) for ((front, back) in text) {
            val ratio = contrast(palette.getValue(front), palette.getValue(back))
            assertTrue("$front on $back in the $theme theme is %.2f:1".format(ratio), ratio >= 4.5)
        }
    }

    @Test
    fun theEdgesOfControlsAndTheSignsCanBeSeen() {
        val shapes = listOf("edge" to "paper", "edge" to "surface", "ink" to "paper", "ink" to "surface")
        for ((theme, palette) in listOf("light" to light, "dark" to dark)) for ((front, back) in shapes) {
            val ratio = contrast(palette.getValue(front), palette.getValue(back))
            assertTrue("$front on $back in the $theme theme is %.2f:1".format(ratio), ratio >= 3.0)
        }
    }

    @Test
    fun theWordsOverTheCameraPictureCanBeReadWhateverThePictureShows() {
        // The veil over the brightest picture there is: white.
        val veiled = over(light.getValue("camera_veil"), 0xFFFFFFFF)
        assertTrue(contrast(light.getValue("camera_text"), veiled) >= 4.5)
    }
}
