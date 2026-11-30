package org.smartsocialcontracts.passportproof.ui

import android.content.Intent
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.ImageButton
import android.widget.ImageView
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
import org.smartsocialcontracts.passportproof.core.progress.Download
import org.smartsocialcontracts.passportproof.core.progress.ProofStep
import org.smartsocialcontracts.passportproof.core.progress.StepState
import org.smartsocialcontracts.passportproof.core.progress.StepStatus
import org.smartsocialcontracts.passportproof.core.protocol.RegistryRefusedException
import org.smartsocialcontracts.passportproof.core.protocol.ReturnLink
import org.smartsocialcontracts.passportproof.returnIntent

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
        val actions = DocumentActions(add = null, showName = { _, _ -> }, keepChipKey = { _, _ -> }, answerWithoutChip = { _, _ -> }, showPhoto = { _, _ -> }, readPhoto = {}, open = {}, rename = {}, delete = {}, deleteAll = { deleted = true }, back = {})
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
        val actions = DocumentActions(add = null, showName = { _, _ -> }, keepChipKey = { _, _ -> }, answerWithoutChip = { _, _ -> }, showPhoto = { _, on -> changes.add(on) }, readPhoto = {}, open = {}, rename = {}, delete = {}, deleteAll = {}, back = {})
        val screen = documentsScreen(ui, Words(paparazzi.context), listOf(catalogue.withoutPhoto), usable = true, kept = 1, remark = null, actions = actions)
        val labels = switches(screen).map { it.text.toString() }
        assertTrue("Show photo is there, next to Show name", ui.text(R.string.document_show_name) in labels && ui.text(R.string.document_show_photo) in labels)
        val showPhoto = switches(screen).single { it.text == ui.text(R.string.document_show_photo) }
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
        val actions = DocumentActions(add = null, showName = { _, _ -> }, keepChipKey = { _, _ -> }, answerWithoutChip = { _, _ -> }, showPhoto = { _, _ -> }, readPhoto = {}, open = { opened = it.nickname }, rename = {}, delete = {}, deleteAll = {}, back = {})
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

    /** Each remembered document has the switch for its key, in the state the record is in, and turning it reaches the activity. */
    @Test
    fun everyRememberedDocumentHasASwitchForHowToOpenItsChip() {
        val ui = Ui(paparazzi.context)
        val catalogue = ScreenCatalogue(paparazzi.context)
        val changed = mutableListOf<Pair<String, Boolean>>()
        val actions = DocumentActions(add = null, showName = { _, _ -> }, keepChipKey = { document, on -> changed += document.nickname to on }, answerWithoutChip = { _, _ -> }, showPhoto = { _, _ -> }, readPhoto = {}, open = {}, rename = {}, delete = {}, deleteAll = {}, back = {})
        val documents = catalogue.documentsForTests
        val screen = documentsScreen(ui, Words(paparazzi.context), documents, usable = true, kept = documents.size, remark = null, actions = actions)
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
        val actions = MrzActions({}, {}, {}, {}, {}, {}, {})
        fun notes(chosen: RememberedDocument?, mayFillKey: Boolean): List<String> {
            val shown = texts(mrzScreen(ui, "Title", false, null, null, chosen, mayFillKey, photo = null, actions = actions).view)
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

    private fun images(view: View): List<ImageView> = when (view) {
        is ImageButton -> emptyList()
        is ImageView -> listOf(view)
        is ViewGroup -> (0 until view.childCount).flatMap { images(view.getChildAt(it)) }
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

    /** The way back names the host of the link exactly as the registry stored it, never decoded, and opens only on a tap. */
    @Test
    fun theWayBackShowsTheLinksHostAsStoredAndOpensOnlyOnATap() {
        val ui = Ui(paparazzi.context)
        var opened = 0
        fun done(returnTo: ReturnTo?) = doneScreen(ui, "Riverside", false, emptyList(), "", "00", false, returnTo, onHome = {})
        val goBack = ui.text(R.string.done_return, "Riverside")
        val host = "xn--bcher-kva.example"
        val button = buttons(done(ReturnTo(host) { opened++ })).single { goBack in it.text }
        assertEquals("$goBack\n$host", button.text.toString())
        assertEquals("showing the screen opens nothing", 0, opened)
        button.performClick()
        assertEquals(1, opened)
        assertTrue("a request without a link has no such button", buttons(done(null)).none { goBack in it.text })
    }

    /** What is handed to the phone to open the link is the link, and nothing of this app. */
    @Test
    fun theReturnIntentCarriesTheLinkAndNothingElse() {
        val url = "https://service.example/done?r=7"
        val intent = returnIntent(ReturnLink.of(url)!!)
        assertEquals(Intent.ACTION_VIEW, intent.action)
        assertEquals(url, intent.dataString)
        assertEquals(setOf(Intent.CATEGORY_BROWSABLE), intent.categories)
        assertNull(intent.extras)
        assertNull(intent.clipData)
        assertNull(intent.component)
        assertNull(intent.`package`)
        assertEquals(0, intent.flags)
    }

    /** While circuit files are fetched, their step says how far the download is, in megabytes. */
    @Test
    fun theStepThatFetchesFilesSaysHowFarItIs() {
        val ui = Ui(paparazzi.context)
        val words = Words(paparazzi.context)
        val steps = listOf(
            StepState(ProofStep.PREPARE, StepStatus.DONE, 2_000, null),
            StepState(ProofStep.DOWNLOAD, StepStatus.RUNNING, 4_000, null, Download(6_291_456, 21_812_000)),
            StepState(ProofStep.PROVE_REQUEST, StepStatus.WAITING, 0, 9_000),
        )
        val shown = texts(ProvingScreen(ui, words).apply { show(steps) }.view)
        assertTrue(ui.text(R.string.step_download) in shown)
        assertTrue("6.3 of 21.8 MB: $shown", ui.text(R.string.step_bytes, words.megabytes(6_291_456), words.megabytes(21_812_000)) in shown)
    }

    /**
     * The proof files screen says what a download can tell (T16) whatever is on the phone, offers to fetch everything while
     * something is missing and there is a registry to fetch from, and to delete only when there is something to delete.
     */
    @Test
    fun theProofFilesScreenOffersToFetchEverythingAndToDeleteWhenThereIsSomethingTo() {
        val ui = Ui(paparazzi.context)
        val done = mutableListOf<String>()
        val everything = ui.text(R.string.files_download_all, "114.4")
        val delete = ui.text(R.string.files_delete)
        fun screen(have: Int, registry: Boolean = true) =
            filesScreen(ui, FilesState(have, 48, "1.0", "114.4"), null, FilesActions(if (registry) { { done += "all" } } else null, { done += "delete" }, {}))
        fun offered(view: View) = buttons(view).map { it.text.toString() }.filter { it == everything || it == delete }

        assertEquals("nothing here yet", listOf(everything), offered(screen(have = 0)))
        assertEquals(listOf(everything, delete), offered(screen(have = 13)))
        assertEquals("all of them are here", listOf(delete), offered(screen(have = 48)))
        assertEquals("no registry to fetch from", listOf(delete), offered(screen(have = 13, registry = false)))
        assertTrue(ui.text(R.string.files_no_registry) in texts(screen(have = 0, registry = false)))
        for (view in listOf(screen(0), screen(48), screen(0, registry = false))) assertTrue(ui.text(R.string.files_tells) in texts(view))

        buttons(screen(have = 13)).forEach { if (it.text.toString() in listOf(everything, delete)) it.performClick() }
        assertEquals(listOf("all", "delete"), done)
    }

    /**
     * "Answer without the chip" is a switch of each remembered document, off unless the user turned it on, with the one
     * sentence that says what it does and what it keeps. Turning it reaches the activity, which deletes or keeps the data.
     */
    @Test
    fun everyRememberedDocumentHasASwitchToAnswerWithoutTheChipThatIsOffUnlessTurnedOn() {
        val ui = Ui(paparazzi.context)
        val catalogue = ScreenCatalogue(paparazzi.context)
        val changed = mutableListOf<Pair<String, Boolean>>()
        val actions = DocumentActions(
            add = null, showName = { _, _ -> }, keepChipKey = { _, _ -> }, answerWithoutChip = { document, on -> changed += document.nickname to on },
            showPhoto = { _, _ -> }, readPhoto = {}, open = {}, rename = {}, delete = {}, deleteAll = {}, back = {},
        )
        val documents = listOf(catalogue.withoutPhoto, catalogue.answersWithoutChip)
        val screen = documentsScreen(ui, Words(paparazzi.context), documents, usable = true, kept = 2, remark = null, actions = actions)
        val withoutChip = switches(screen).filter { it.text == ui.text(R.string.document_without_chip) }
        assertEquals("off for a document that was not asked to, on for one that was", listOf(false, true), withoutChip.map { it.isChecked })
        val sentence = "Answer requests that don't need the chip without holding the passport to the phone."
        assertEquals("the sentence that says what it does, under each switch", 2, texts(screen).count { it.startsWith(sentence) })
        withoutChip[0].performClick()
        withoutChip[1].performClick()
        assertEquals(listOf("Work passport" to true, "My passport" to false), changed)

        // Where a document is remembered or added, the switch is there too, and off.
        val forms = listOf(
            proveScreen(ui, "", known = null, notChosen = null, canRemember = true, actions = ProveActions({}, null, {}, {})),
            addDocumentScreen(ui, known = null, photo = PhotoRead.NOT_ASKED, problem = null, onAdd = {}, onCancel = {}),
        )
        for (form in forms) assertEquals(listOf(false), switches(form).filter { it.text == ui.text(R.string.document_without_chip) }.map { it.isChecked })
    }

    /** What the user chose in the form reaches the activity: remembered with or without answering without the chip. */
    @Test
    fun theFormsPassOnWhetherTheDocumentMayAnswerWithoutItsChip() {
        val ui = Ui(paparazzi.context)
        val wanted = mutableListOf<Boolean>()
        for (turnOn in listOf(false, true)) {
            val form = addDocumentScreen(ui, known = null, photo = PhotoRead.NOT_ASKED, problem = null, onAdd = { wanted += it.answerWithoutChip }, onCancel = {})
            if (turnOn) switches(form).single { it.text == ui.text(R.string.document_without_chip) }.performClick()
            buttons(form).single { it.text == ui.text(R.string.add_save) }.performClick()
        }
        assertEquals(listOf(false, true), wanted)
    }

    /**
     * Before a proof is made from what the phone keeps, the screen says that the chip will not be read and what the proof
     * will say about the chip, and the chip can be read instead. A document that must be registered first has only that way.
     */
    @Test
    fun beforeAnAnswerWithoutTheChipTheScreenSaysThatTheChipWillNotBeRead() {
        val ui = Ui(paparazzi.context)
        val done = mutableListOf<String>()
        val actions = WithoutChipActions({ done += "start" }, { done += "chip" }, {}, {})
        fun screen(hasChipKey: Boolean, mustReadChip: String? = null) = withoutChipScreen(ui, "My passport", "Riverside", hasChipKey, mustReadChip, actions)

        val withKey = texts(screen(hasChipKey = true))
        assertTrue(ui.text(R.string.without_chip_title) in withKey)
        assertEquals("The chip will not be read", ui.text(R.string.without_chip_title))
        assertTrue("the result will say aa_skipped", ui.text(R.string.without_chip_key) in withKey)
        assertTrue("the result will say none_unsupported", ui.text(R.string.chip_none) in texts(screen(hasChipKey = false)))
        assertTrue(ui.text(R.string.chip_none) !in withKey)

        buttons(screen(true)).single { it.text == ui.text(R.string.without_chip_start) }.performClick()
        buttons(screen(true)).single { it.text == ui.text(R.string.without_chip_read) }.performClick()
        assertEquals(listOf("start", "chip"), done)

        val notRegistered = screen(true, mustReadChip = ui.text(R.string.flow_registering_needs_chip))
        assertTrue(ui.text(R.string.flow_registering_needs_chip) in texts(notRegistered))
        assertTrue("no way to answer without the chip is offered", buttons(notRegistered).none { it.text == ui.text(R.string.without_chip_start) })
        buttons(notRegistered).single { it.text == ui.text(R.string.scan_title) }.performClick()
        assertEquals(listOf("start", "chip", "chip"), done)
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
