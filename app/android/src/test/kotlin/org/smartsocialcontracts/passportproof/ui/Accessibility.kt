package org.smartsocialcontracts.passportproof.ui

import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.widget.CompoundButton
import android.widget.EditText
import android.widget.ImageView
import android.widget.TextView

/**
 * What a screen reader user, a user with large text or a user with a broad thumb would trip over on a screen that has
 * been laid out: a control without a name, a picture without words, something to tap that is smaller than 48 dp, or
 * text that does not fit its place. An empty list means none was found.
 */
object Accessibility {
    private const val MIN_TOUCH_DP = 48

    fun problems(root: View): List<String> {
        val views = all(root)
        val labelled = views.filterIsInstance<TextView>().map { it.labelFor }.filter { it != View.NO_ID }.toSet()
        val density = root.resources.displayMetrics.density
        return views.flatMap { view ->
            listOfNotNull(
                "no name for a screen reader".takeIf { isControl(view) && !hasName(view, labelled) },
                "smaller than $MIN_TOUCH_DP dp: ${(view.width / density).toInt()} x ${(view.height / density).toInt()} dp"
                    .takeIf { isControl(view) && (view.width < MIN_TOUCH_DP * density - 1 || view.height < MIN_TOUCH_DP * density - 1) },
                "a picture a screen reader would meet without words".takeIf { isPicture(view) && isReadOut(view) && view.contentDescription.isNullOrEmpty() },
                "text that does not fit".takeIf { view is TextView && view !is EditText && !fits(view) },
                "a hint that does not fit".takeIf { view is EditText && !hintFits(view) },
            ).map { "$it: ${describe(view)}" }
        }
    }

    /** The view and everything in it that is shown. What is hidden (a panel that opens on a switch) is checked in the state that shows it. */
    private fun all(view: View): List<View> = when {
        view.visibility != View.VISIBLE -> emptyList()
        view is ViewGroup -> listOf(view) + (0 until view.childCount).flatMap { all(view.getChildAt(it)) }
        else -> listOf(view)
    }

    /** Something the user operates: it reacts to a tap, takes text, or switches. */
    private fun isControl(view: View) = view.hasOnClickListeners() || view is EditText || view is CompoundButton

    private fun hasName(view: View, labelled: Set<Int>): Boolean = when {
        !view.contentDescription.isNullOrEmpty() -> true
        view is EditText -> view.id in labelled || !view.hint.isNullOrEmpty()
        view is TextView -> view.text.isNotEmpty()
        view is ViewGroup -> all(view).any { it is TextView && it.text.isNotEmpty() }
        else -> false
    }

    /** An image, or a view of the app's own that draws itself. */
    private fun isPicture(view: View) = view is ImageView || (view !is ViewGroup && view !is TextView && view.javaClass.name.startsWith("org.smartsocialcontracts"))

    private fun isReadOut(view: View) = view.importantForAccessibility != View.IMPORTANT_FOR_ACCESSIBILITY_NO

    /** All lines are there, none is cut short, and the view is as high as its text. */
    private fun fits(view: TextView): Boolean {
        val layout = view.layout ?: return view.text.isEmpty()
        val cut = (0 until layout.lineCount).any { layout.getEllipsisCount(it) > 0 }
        return !cut && layout.height <= view.height - view.paddingTop - view.paddingBottom + 1 && layout.width <= view.width
    }

    /** The grey words in an empty field of one line are all there. A field of several lines wraps them. */
    private fun hintFits(field: EditText): Boolean {
        val oneLine = field.inputType and InputType.TYPE_TEXT_FLAG_MULTI_LINE == 0
        return !oneLine || field.paint.measureText(field.hint?.toString().orEmpty()) <= field.width - field.paddingLeft - field.paddingRight
    }

    private fun describe(view: View): String {
        val words = (view as? TextView)?.text?.takeIf { it.isNotEmpty() } ?: view.contentDescription ?: ""
        return "${view.javaClass.simpleName} \"$words\""
    }
}
