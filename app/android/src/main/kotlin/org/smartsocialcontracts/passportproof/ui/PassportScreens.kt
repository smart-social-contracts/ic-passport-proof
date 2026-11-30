package org.smartsocialcontracts.passportproof.ui

import android.graphics.Rect
import android.graphics.RectF
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import org.smartsocialcontracts.passportproof.R
import org.smartsocialcontracts.passportproof.core.documents.RememberedDocument
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey
import org.smartsocialcontracts.passportproof.core.mrz.MrzParser
import org.smartsocialcontracts.passportproof.nfc.AntennaSpot

class MrzActions(
    /** [read] turns what was typed into the key that opens the chip, or throws MrzException. */
    val next: (read: () -> MrzKey) -> Unit,
    /** The photo switch was turned on or off (where the screen has one). */
    val photo: (Boolean) -> Unit,
    val camera: () -> Unit,
    /** Between the three fields and the zone's lines. */
    val otherWay: () -> Unit,
    /** Null when there is nothing to choose from. */
    val choose: (() -> Unit)?,
    val cancel: () -> Unit,
    val back: () -> Unit,
)

class MrzScreen(val view: View, private val ui: Ui, private val problems: LinearLayout) {
    /** Says what is wrong with what was typed, and keeps what was typed. */
    fun showProblem(text: String) {
        problems.removeAllViews()
        problems.addView(ui.alert(text))
        problems.announceForAccessibility(text)
        problems.post { problems.requestRectangleOnScreen(Rect(0, 0, problems.width, problems.height)) }
    }
}

/**
 * The details that open the chip, typed as three fields or as the zone's lines. [fromCamera] is what the camera read,
 * for the user to compare; [chosen] the remembered document the user picked, whose expiry date is filled in, and which
 * says so if its photo will be read too. [mayFillKey] is set when nothing was picked but there are remembered documents:
 * the one that is read may get its key from these details, and the screen says so. [title] says what the passport is
 * read for. [photo] is the state of the switch that asks for the photo to be read with the passport that is being added
 * (R9), or null where there is none.
 */
fun mrzScreen(ui: Ui, title: String, zoneMode: Boolean, problem: String?, fromCamera: MrzKey?, chosen: RememberedDocument?, mayFillKey: Boolean, photo: Boolean?, actions: MrzActions): MrzScreen {
    val content = mutableListOf<View>(ui.title(title), ui.lead(ui.text(R.string.mrz_lead)))
    chosen?.let {
        val name = it.nickname.ifEmpty { ui.text(R.string.document_unnamed) }
        content.add(ui.remark(ui.text(R.string.mrz_chosen, name) + if (it.photoPending) " " + ui.text(R.string.mrz_chosen_photo) else ""))
    }
    // Where the details may become a document's key (see Documents.seen), the screen says so before they are typed.
    if (chosen != null && chosen.keepChipKey && chosen.chipKey == null) content.add(ui.note(ui.text(R.string.mrz_will_save)))
    if (chosen == null && mayFillKey) content.add(ui.note(ui.text(R.string.mrz_may_save)))
    if (fromCamera != null) content.add(ui.remark(ui.text(R.string.mrz_from_camera)))
    val problems = ui.column()
    problem?.let { problems.addView(ui.alert(it)) }
    content.add(problems)
    content.add(with(ui) { secondaryButton(text(R.string.mrz_camera), actions.camera).gap(Ui.GAP_LARGE) })
    actions.choose?.let { content.add(ui.textButton(ui.text(R.string.mrz_choose), it)) }

    val read: () -> MrzKey
    if (zoneMode) {
        val zone = ui.field(ui.text(R.string.mrz_zone), ui.text(R.string.mrz_zone_hint), InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS, lines = 3)
        content.add(zone.view)
        content.add(ui.note(ui.text(R.string.mrz_zone_help)))
        read = { MrzParser.parse(zone.input.text.toString().lines()) }
    } else {
        val capitals = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS
        val digits = InputType.TYPE_CLASS_NUMBER
        fun check() = ui.field(ui.text(R.string.mrz_check), ui.text(R.string.mrz_optional), digits)
        val number = ui.field(ui.text(R.string.mrz_number), type = capitals)
        val birth = ui.field(ui.text(R.string.mrz_birth), ui.text(R.string.mrz_date_hint), digits)
        val expiry = ui.field(ui.text(R.string.mrz_expiry), ui.text(R.string.mrz_date_hint), digits)
        val checks = listOf(check(), check(), check())
        val can = ui.field(ui.text(R.string.mrz_can), ui.text(R.string.mrz_can_hint), digits)
        fromCamera?.let {
            number.input.setText(it.documentNumber)
            birth.input.setText(it.birthDate)
            expiry.input.setText(it.expiryDate)
        }
        if (fromCamera == null && chosen != null) expiry.input.setText(chosen.expiry)
        listOf(number, birth, expiry).zip(checks).forEach { (value, check) -> content.add(pair(ui, value, check)) }
        content.add(ui.note(ui.text(R.string.mrz_check_note)))
        content.add(can.view)
        fun typed(field: Field) = field.input.text.toString()
        read = { MrzKey.fromFields(typed(number), typed(birth), typed(expiry), typed(checks[0]), typed(checks[1]), typed(checks[2]), typed(can)) }
    }
    content.add(ui.textButton(ui.text(if (zoneMode) R.string.mrz_use_fields else R.string.mrz_use_zone), actions.otherWay))
    photo?.let { content.add(ui.card(ui.switch(ui.text(R.string.mrz_photo), it, actions.photo), ui.note(ui.text(R.string.mrz_photo_note)))) }
    val buttons = listOf(ui.primaryButton(ui.text(R.string.continue_)) { actions.next(read) }, ui.textButton(ui.text(R.string.cancel), actions.cancel))
    return MrzScreen(ui.screen(title, actions.back, content, buttons), ui, problems)
}

/** A value and, narrower beside it, its optional check digit. With large text the two go under each other, so that both stay readable. */
private fun pair(ui: Ui, value: Field, check: Field): View = with(ui) {
    if (context.resources.configuration.fontScale > LARGE_TEXT) return column(value.view, check.view).gap(Ui.GAP_LARGE)
    (check.view.layoutParams as LinearLayout.LayoutParams).marginStart = dp(Ui.GAP)
    row(value.view, check.view, weights = listOf(2f, 1f), top = Ui.GAP_LARGE).apply { gravity = Gravity.BOTTOM }
}

/** The font scale from which two fields no longer fit side by side on a narrow phone. */
private const val LARGE_TEXT = 1.3f

class CameraScreen(val view: View, val status: TextView)

/**
 * The camera picture with a frame to aim at, what to do in words, and the way to do it by hand instead. The same
 * screen for the machine readable zone and for a request's QR code. Light text on a dark veil in both themes: the
 * picture behind it can be anything.
 */
fun cameraScreen(ui: Ui, picture: View, frame: (Float, Float) -> RectF, pictureMeans: String, hint: String, byHand: String, onByHand: () -> Unit, onBack: () -> Unit): CameraScreen {
    val status = TextView(ui.context).apply {
        text = hint
        textSize = 16f
        setTextColor(ui.color(R.color.camera_text))
        accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
    }
    val top = LinearLayout(ui.context).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setBackgroundColor(ui.color(R.color.camera_veil))
        setPadding(0, ui.dp(4), ui.dp(Ui.GUTTER), ui.dp(8))
        addView(ui.backButton(onBack, tint = R.color.camera_text))
        addView(status, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = ui.dp(Ui.GAP) })
    }
    val button = ui.primaryButton(byHand, onByHand).apply {
        setBackgroundResource(R.drawable.button_camera)
        setTextColor(ui.color(R.color.camera_ink))
    }
    val view = FrameLayout(ui.context).apply {
        addView(picture, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        addView(FrameGuideView(ui.context, frame, pictureMeans), FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        addView(top, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.TOP))
        addView(button, FrameLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT, Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL).apply { bottomMargin = ui.dp(Ui.GAP_LARGE) })
    }
    return CameraScreen(view, status)
}

/** What the chip screen is showing. */
sealed class ScanState {
    object NoNfc : ScanState()
    object NfcOff : ScanState()
    object Listening : ScanState()

    /** Reading failed. [hint] says what to do about it; [wrongDetails] means trying again with the same details cannot help. */
    class Failed(val hint: String, val wrongDetails: Boolean) : ScanState()
}

class ScanActions(val retry: () -> Unit, val changeDetails: () -> Unit, val nfcSettings: () -> Unit, val cancel: () -> Unit, val back: () -> Unit)

/** [status] is the line that says what the reader is doing; null when it is not listening. */
class ScanScreen(val view: View, val status: TextView?)

/**
 * Reading the chip: where to hold the passport (this phone's own antenna if [antenna] is known), what is happening, and,
 * when it failed, why and a clear way to try again. [savedFor] is the nickname of the remembered document whose saved
 * key opens the chip, so that nothing was typed.
 */
fun scanScreen(ui: Ui, state: ScanState, antenna: AntennaSpot?, savedFor: String?, actions: ScanActions): ScanScreen {
    val guide = listOf(
        NfcGuideView(ui.context, antenna, pictureInWords(ui, antenna)),
        ui.note(ui.text(if (antenna != null) R.string.scan_where_known else R.string.scan_where_unknown)),
        ui.note(ui.text(R.string.scan_cover)),
    )
    val cancel = ui.textButton(ui.text(R.string.cancel), actions.cancel)
    val change = ui.textButton(ui.text(R.string.scan_change), actions.changeDetails)
    var status: TextView? = null
    val name = ui.text(if (state is ScanState.Failed) R.string.scan_failed else R.string.scan_title)
    val content: List<View>
    val buttons: List<View>
    when (state) {
        ScanState.NoNfc -> {
            content = listOf(ui.title(name), ui.alert(ui.text(R.string.scan_no_nfc)))
            buttons = listOf(cancel)
        }
        ScanState.NfcOff -> {
            content = listOf(ui.title(name), ui.alert(ui.text(R.string.scan_nfc_off)))
            buttons = listOf(ui.primaryButton(ui.text(R.string.scan_nfc_settings), actions.nfcSettings), cancel)
        }
        ScanState.Listening -> {
            val (line, text) = ui.busy(ui.text(R.string.scan_waiting))
            status = text
            content = listOfNotNull(ui.title(name), ui.lead(ui.text(R.string.scan_lead)), savedFor?.let { ui.remark(ui.text(R.string.scan_saved, it)) }, line) + guide
            buttons = listOf(change, cancel)
        }
        is ScanState.Failed -> {
            content = listOf(ui.sign(R.drawable.ic_alert), with(ui) { title(name).gap(Ui.GAP_LARGE) }, ui.alert(state.hint)) + if (state.wrongDetails) emptyList() else guide
            buttons = if (state.wrongDetails) {
                listOf(ui.primaryButton(ui.text(R.string.scan_check_details), actions.changeDetails), cancel)
            } else {
                listOf(ui.primaryButton(ui.text(R.string.try_again), actions.retry), change, cancel)
            }
        }
    }
    return ScanScreen(ui.screen(name, actions.back, content, buttons), status)
}

private fun pictureInWords(ui: Ui, antenna: AntennaSpot?): String {
    if (antenna == null) return ui.text(R.string.scan_picture_unknown)
    val where = when (antenna.part) {
        AntennaSpot.Part.TOP -> R.string.scan_position_top
        AntennaSpot.Part.MIDDLE -> R.string.scan_position_middle
        AntennaSpot.Part.BOTTOM -> R.string.scan_position_bottom
    }
    return ui.text(R.string.scan_picture_known, ui.text(where))
}
