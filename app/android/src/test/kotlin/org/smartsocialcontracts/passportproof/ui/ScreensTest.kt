package org.smartsocialcontracts.passportproof.ui

import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.Switch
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
        val actions = DocumentActions(add = null, showName = { _, _ -> }, showPhoto = { _, _ -> }, readPhoto = {}, open = {}, rename = {}, delete = {}, deleteAll = { deleted = true }, back = {})
        fun deleteAll(kept: Int) = buttons(documentsScreen(ui, Words(paparazzi.context), emptyList(), usable = false, kept = kept, remark = null, actions = actions))
            .singleOrNull { it.text == ui.text(R.string.delete_all) }

        assertNull("nothing is kept, nothing to delete", deleteAll(kept = 0))
        deleteAll(kept = 1)!!.performClick()
        assertTrue(deleted)
    }

    /** "Show photo" is off for a document that has not asked for it, and turning it on or off is told to the activity. */
    @Test
    fun everyDocumentHasAShowPhotoSwitchThatIsOffUntilTheUserTurnsItOn() {
        val ui = Ui(paparazzi.context)
        val catalogue = ScreenCatalogue(paparazzi.context)
        val changes = mutableListOf<Boolean>()
        val actions = DocumentActions(add = null, showName = { _, _ -> }, showPhoto = { _, on -> changes.add(on) }, readPhoto = {}, open = {}, rename = {}, delete = {}, deleteAll = {}, back = {})
        val screen = documentsScreen(ui, Words(paparazzi.context), listOf(catalogue.withoutPhoto), usable = true, kept = 1, remark = null, actions = actions)
        val (showName, showPhoto) = switches(screen)
        assertEquals(ui.text(R.string.document_show_name), showName.text.toString())
        assertEquals(ui.text(R.string.document_show_photo), showPhoto.text.toString())
        assertTrue("off by default", !showPhoto.isChecked)
        showPhoto.performClick()
        assertEquals(listOf(true), changes)
    }

    /** The photo of a document opens the document's own screen; a document without one has a plain figure and nothing to open. */
    @Test
    fun thePhotoIsAButtonThatOpensTheDocumentAndAFigureWithoutOne() {
        val ui = Ui(paparazzi.context)
        val catalogue = ScreenCatalogue(paparazzi.context)
        var opened: String? = null
        val actions = DocumentActions(add = null, showName = { _, _ -> }, showPhoto = { _, _ -> }, readPhoto = {}, open = { opened = it.nickname }, rename = {}, delete = {}, deleteAll = {}, back = {})
        val screen = documentsScreen(ui, Words(paparazzi.context), listOf(catalogue.withPhoto, catalogue.withoutPhoto), usable = true, kept = 2, remark = null, actions = actions)
        val pictures = images(screen)
        assertEquals("one photo and one figure", 2, pictures.size)
        assertTrue(pictures[0].isClickable)
        assertEquals(ui.text(R.string.document_photo_open, "My passport"), pictures[0].contentDescription)
        assertTrue(!pictures[1].isClickable)
        pictures[0].performClick()
        assertEquals("My passport", opened)
    }

    /** The photo is shown in My documents only: the screen that asks which document a request is about shows the figure. */
    @Test
    fun theDocumentPickerOfARequestDoesNotShowThePhoto() {
        val ui = Ui(paparazzi.context)
        val catalogue = ScreenCatalogue(paparazzi.context)
        fun pictures(screen: View) = images(screen).map { it.drawable }
        val list = pictures(documentsScreen(ui, Words(paparazzi.context), listOf(catalogue.withPhoto), usable = true, kept = 1, remark = null, actions = catalogue.documentActions))
        assertTrue("My documents shows it", list.any { it is android.graphics.drawable.BitmapDrawable })
        val picker = pictures(documentPickerScreen(ui, Words(paparazzi.context), listOf(catalogue.withPhoto), {}, {}))
        assertTrue("the picker does not", picker.none { it is android.graphics.drawable.BitmapDrawable })
    }

    private fun switches(view: View): List<Switch> = when (view) {
        is Switch -> listOf(view)
        is ViewGroup -> (0 until view.childCount).flatMap { switches(view.getChildAt(it)) }
        else -> emptyList()
    }

    private fun images(view: View): List<ImageView> = when (view) {
        is ImageButton -> emptyList()
        is ImageView -> listOf(view)
        is ViewGroup -> (0 until view.childCount).flatMap { images(view.getChildAt(it)) }
        else -> emptyList()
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
