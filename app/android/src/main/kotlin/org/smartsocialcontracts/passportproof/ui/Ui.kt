package org.smartsocialcontracts.passportproof.ui

import android.content.Context
import android.os.Build
import android.graphics.Color
import android.graphics.Typeface
import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView

/** Small helpers that build plain Views. No AndroidX, no Compose, no XML layouts. */
class Ui(private val context: Context) {
    private val density = context.resources.displayMetrics.density

    fun dp(value: Int) = (value * density).toInt()

    /** A scrolling column with a 16 dp gutter. */
    fun screen(vararg children: View): View {
        val column = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(24), dp(16), dp(24))
        }
        children.forEach { column.addView(it, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)) }
        return ScrollView(context).apply { addView(column) }
    }

    fun title(text: String) = TextView(context).apply {
        this.text = text
        textSize = 24f
        setTypeface(typeface, Typeface.BOLD)
        setPadding(0, 0, 0, dp(12))
    }

    fun heading(text: String) = TextView(context).apply {
        this.text = text
        textSize = 14f
        setTypeface(typeface, Typeface.BOLD)
        setPadding(0, dp(16), 0, dp(4))
    }

    fun body(text: String) = TextView(context).apply {
        this.text = text
        textSize = 16f
        setPadding(0, dp(2), 0, dp(2))
    }

    /** An identifier the user may need to compare or copy: monospace and selectable. */
    fun identifier(text: String) = TextView(context).apply {
        this.text = text
        textSize = 14f
        typeface = Typeface.MONOSPACE
        setTextIsSelectable(true)
        setPadding(0, dp(2), 0, dp(2))
    }

    /** A loud strip across the screen, for what the user must not miss: a test registry, for example. */
    fun banner(text: String) = TextView(context).apply {
        this.text = text
        textSize = 16f
        setTypeface(typeface, Typeface.BOLD)
        setTextColor(Color.WHITE)
        setBackgroundColor(Color.rgb(0xB0, 0x00, 0x20))
        setPadding(dp(12), dp(10), dp(12), dp(10))
    }

    fun error(text: String) = body(text).apply { setTextColor(Color.rgb(0xB0, 0x00, 0x20)) }

    fun note(text: String) = body(text).apply {
        textSize = 13f
        setTextColor(Color.DKGRAY)
    }

    fun button(text: String, onClick: () -> Unit) = Button(context).apply {
        this.text = text
        isAllCaps = false
        setOnClickListener { onClick() }
    }

    fun input(hint: String, type: Int = InputType.TYPE_CLASS_TEXT, lines: Int = 1) = EditText(context).apply {
        this.hint = hint
        inputType = if (lines > 1) type or InputType.TYPE_TEXT_FLAG_MULTI_LINE else type
        setLines(lines)
        // The keyboard must not learn passport data, and no suggestion bar may keep it.
        inputType = inputType or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
    }

    fun spinner(text: String) = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        setPadding(0, dp(16), 0, dp(16))
        addView(ProgressBar(context))
        addView(body(text).apply { setPadding(dp(16), 0, 0, 0) })
    }

    fun row(vararg children: View) = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        children.forEach { addView(it, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)) }
    }
}
