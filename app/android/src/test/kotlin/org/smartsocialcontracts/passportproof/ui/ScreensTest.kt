package org.smartsocialcontracts.passportproof.ui

import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.Switch
import android.widget.TextView
import app.cash.paparazzi.DeviceConfig
import app.cash.paparazzi.Paparazzi
import com.android.resources.Density
import com.android.resources.NightMode
import com.android.resources.ScreenOrientation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.smartsocialcontracts.passportproof.R
import org.smartsocialcontracts.passportproof.core.documents.RememberedDocument
import org.smartsocialcontracts.passportproof.core.protocol.RegistryRefusedException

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

    /**
     * What is kept can be more than can be shown: records whose key went with a removed screen lock. "Delete all" must
     * be there for them too, or they could never be removed.
     */
    @Test
    fun deleteAllIsOfferedWheneverAnythingIsKeptEvenIfNothingCanBeShown() {
        val ui = Ui(paparazzi.context)
        var deleted = false
        val actions = DocumentActions(add = null, showName = { _, _ -> }, keepChipKey = { _, _ -> }, rename = {}, delete = {}, deleteAll = { deleted = true }, back = {})
        fun deleteAll(kept: Int) = buttons(documentsScreen(ui, Words(paparazzi.context), emptyList(), usable = false, kept = kept, actions = actions))
            .singleOrNull { it.text == ui.text(R.string.delete_all) }

        assertNull("nothing is kept, nothing to delete", deleteAll(kept = 0))
        deleteAll(kept = 1)!!.performClick()
        assertTrue(deleted)
    }

    /** Each remembered document has the switch for its key, in the state the record is in, and turning it reaches the activity. */
    @Test
    fun everyRememberedDocumentHasASwitchForHowToOpenItsChip() {
        val ui = Ui(paparazzi.context)
        val catalogue = ScreenCatalogue(paparazzi.context)
        val changed = mutableListOf<Pair<String, Boolean>>()
        val actions = DocumentActions(add = null, showName = { _, _ -> }, keepChipKey = { document, on -> changed += document.nickname to on }, rename = {}, delete = {}, deleteAll = {}, back = {})
        val documents = catalogue.documentsForTests
        val screen = documentsScreen(ui, Words(paparazzi.context), documents, usable = true, kept = documents.size, actions = actions)
        val label = ui.text(R.string.document_keep_key)
        val keySwitches = switches(screen).filter { it.text == label }
        assertEquals(documents.map { it.keepChipKey }, keySwitches.map { it.isChecked })
        keySwitches[0].performClick()
        keySwitches[2].performClick()
        assertEquals(listOf("My passport" to false, "" to true), changed)
    }

    /** The details screen says, before anything is typed, when the details may become a remembered document's key. */
    @Test
    fun theDetailsScreenSaysWhenTheDetailsMayBecomeAKey() {
        val ui = Ui(paparazzi.context)
        val (kept, toBeKept, notKept) = ScreenCatalogue(paparazzi.context).documentsForTests
        val will = ui.text(R.string.mrz_will_save)
        val may = ui.text(R.string.mrz_may_save)
        val actions = MrzActions({}, {}, {}, {}, {}, {})
        fun notes(chosen: RememberedDocument?, mayFillKey: Boolean): List<String> {
            val shown = texts(mrzScreen(ui, "Title", false, null, null, chosen, mayFillKey, actions).view)
            return listOf(will, may).filter { it in shown }
        }
        assertEquals("a chosen document that will get its key", listOf(will), notes(toBeKept, mayFillKey = false))
        assertEquals("nothing chosen, documents remembered", listOf(may), notes(null, mayFillKey = true))
        assertEquals("nothing remembered", emptyList<String>(), notes(null, mayFillKey = false))
        assertEquals("a chosen document that has its key", emptyList<String>(), notes(kept, mayFillKey = false))
        assertEquals("a chosen document that keeps none", emptyList<String>(), notes(notKept, mayFillKey = false))
    }

    private fun texts(view: View): List<String> = when (view) {
        is TextView -> listOf(view.text.toString())
        is ViewGroup -> (0 until view.childCount).flatMap { texts(view.getChildAt(it)) }
        else -> emptyList()
    }

    private fun switches(view: View): List<Switch> = when (view) {
        is Switch -> listOf(view)
        is ViewGroup -> (0 until view.childCount).flatMap { switches(view.getChildAt(it)) }
        else -> emptyList()
    }

    /** The registry's own words for a passport that was used twice in one scope are for a developer; the user gets a sentence. */
    @Test
    fun aPassportThatAlreadyAnsweredIsToldInPlainWordsAndOtherRefusalsAreNot() {
        val words = Words(paparazzi.context)
        val registrysText = "this document has already answered a request in this scope (nullifier used)"
        val answered = words.of(RegistryRefusedException(registrysText))
        assertEquals("This passport has already answered this service for this purpose. Each passport counts once.", answered.text)
        assertEquals("the registry's text stays as the technical detail", registrysText, answered.detail)
        assertEquals("The registry refused.", words.of(RegistryRefusedException("request already answered")).text)
    }

    private fun buttons(view: View): List<Button> = when (view) {
        is Button -> listOf(view)
        is ViewGroup -> (0 until view.childCount).flatMap { buttons(view.getChildAt(it)) }
        else -> emptyList()
    }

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
