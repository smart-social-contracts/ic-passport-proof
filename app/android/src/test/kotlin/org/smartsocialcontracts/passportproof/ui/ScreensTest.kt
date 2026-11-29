package org.smartsocialcontracts.passportproof.ui

import android.view.View
import app.cash.paparazzi.DeviceConfig
import app.cash.paparazzi.Paparazzi
import com.android.resources.Density
import com.android.resources.NightMode
import com.android.resources.ScreenOrientation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * Draws every screen of the app on the JVM, in light and dark, with text twice as large and in German, and checks each
 * one for what the accessibility rules ask ([Accessibility]). The app itself cannot be photographed: its window is
 * FLAG_SECURE (R1). This draws the same Views with Paparazzi, a test-only tool that is never part of the APK.
 *
 * In a plain test run the pictures end up in the build folder's report and are compared with nothing. The Gradle task
 * `screenshots` keeps them: it files each picture by the set its name starts with ("all" and "readme" go to docs/ui,
 * see android/build.gradle.kts and app/README.md).
 */
class ScreensTest {
    @get:Rule
    val paparazzi = Paparazzi(deviceConfig = PHONE, theme = THEME, appCompatEnabled = false, useDeviceResolution = true)

    /**
     * Draws and checks the screens of the catalogue. A picture is named "<set>.<screen><suffix>". With [wholeLength] a
     * screen that is longer than the phone is drawn on a phone that is as long as the screen, so that the picture shows
     * all of it; the camera screens always fill the window as it is.
     */
    private fun draw(set: String, config: DeviceConfig, suffix: String = "", wholeLength: Boolean = true, only: Set<String>? = null) {
        for (landscape in listOf(false, true)) {
            val device = if (landscape) config.copy(orientation = ScreenOrientation.LANDSCAPE) else config
            paparazzi.unsafeUpdateConfig(deviceConfig = device, theme = THEME)
            val all = ScreenCatalogue(paparazzi.context).shots
            val shots = all.filter { it.landscape == landscape && (only == null || it.name in only) }
            val lengths = shots.associate { it.name to if (wholeLength && !landscape) maxOf(device.screenHeight, lengthOf(it.build(), device.screenWidth)) else device.screenHeight }
            for (shot in shots) {
                // A view belongs to the configuration it was built in: build it again on the phone of its length.
                paparazzi.unsafeUpdateConfig(deviceConfig = device.copy(screenHeight = lengths.getValue(shot.name)), theme = THEME)
                val view = ScreenCatalogue(paparazzi.context).shots.single { it.name == shot.name }.build()
                // The whole set is numbered in the catalogue's order, which is the order of a request: so its files sort that way.
                val number = if (only == null) "%02d-".format(all.indexOf(shot) + 1) else ""
                paparazzi.snapshot(view, "$set.$number${shot.name}$suffix")
                assertEquals("${shot.name}$suffix ($set)", emptyList<String>(), Accessibility.problems(view))
            }
        }
    }

    /** How long a screen is when nothing has to scroll, in pixels. */
    private fun lengthOf(view: View, width: Int): Int {
        view.measure(View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY), View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
        return view.measuredHeight
    }

    @Test
    fun everyScreenInLightAndDark() {
        draw("all", PHONE, suffix = "-light")
        draw("all", PHONE.copy(nightMode = NightMode.NIGHT), suffix = "-dark")
    }

    @Test
    fun everyScreenWithTextTwiceAsLarge() = draw("large-text", PHONE.copy(fontScale = 2f))

    /** German is the longest of the translations: what fits in German fits in the others. */
    @Test
    fun everyScreenInGerman() = draw("german", PHONE.copy(locale = "de"))

    @Test
    fun theScreensOfTheReadmeAsAPhoneShowsThem() =
        draw("readme", PHONE, wholeLength = false, only = setOf("home", "consent", "chip-waiting-antenna-known", "proving-new-document", "done"))

    @Test
    fun theCatalogueNamesEachScreenOnce() {
        val names = ScreenCatalogue(paparazzi.context).shots.map { it.name }
        assertEquals(names.size, names.toSet().size)
        assertTrue(names.all { it.matches(Regex("[a-z0-9-]+")) })
    }

    private companion object {
        const val THEME = "Theme.App"

        /** A phone of 360 by 780 dp, drawn at two pixels per dp. */
        val PHONE = DeviceConfig(screenHeight = 1560, screenWidth = 720, xdpi = 320, ydpi = 320, density = Density.XHIGH, softButtons = false)
    }
}
