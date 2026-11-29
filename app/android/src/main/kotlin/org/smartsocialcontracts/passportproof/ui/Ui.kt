package org.smartsocialcontracts.passportproof.ui

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.BitmapFactory
import android.graphics.Typeface
import android.os.Build
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import org.smartsocialcontracts.passportproof.R

/** A labelled text field: [view] goes on the screen, [input] is read. */
class Field(val view: View, val input: EditText)

/**
 * The design system: the few parts every screen is built from, so that all screens look and behave alike. Plain
 * framework Views built in code: no XML layouts, no AndroidX, no Material Components (R3, R12).
 *
 * - Colours: the palette of res/values/colors.xml (whites, blacks, greys) and its dark twin; nothing else.
 * - Type: [title] 28, [lead] 17, [body] 16, [note] and [mono] 14, [section] 13, all in sp, so the user's font size
 *   applies. No text has a fixed height.
 * - Space: a 24 dp gutter; parts sit 12 dp apart, sections 32 dp. Each part brings its own gap above it.
 * - Touch: everything that can be tapped is at least 48 dp high.
 * - Problems are said with a frame, a sign and words, never with a colour.
 */
class Ui(val context: Context) {
    private val density = context.resources.displayMetrics.density
    private val medium = Typeface.create("sans-serif-medium", Typeface.NORMAL)

    fun dp(value: Int) = (value * density).toInt()

    fun color(id: Int) = context.getColor(id)

    fun text(id: Int, vararg args: Any): String = context.getString(id, *args)

    // Text

    fun title(text: String) = label(text, 28f, R.color.ink, GAP_LARGE).apply {
        typeface = medium
        // Large type needs less air between its lines than body text.
        setLineSpacing(0f, 1.1f)
        markAsHeading(this)
    }

    /** The sentence under a title that says what the screen is for. */
    fun lead(text: String) = label(text, 17f, R.color.ink_soft, GAP)

    /** The small label that starts a section. */
    fun section(text: String) = label(text, 13f, R.color.ink_soft, GAP_SECTION).apply {
        typeface = medium
        isAllCaps = true
        letterSpacing = 0.08f
        markAsHeading(this)
    }

    fun body(text: String) = label(text, 16f, R.color.ink, GAP)

    fun note(text: String) = label(text, 14f, R.color.ink_soft, GAP_SMALL)

    /** An identifier the user may need to compare or copy: monospace and selectable. */
    fun mono(text: String) = label(text, 14f, R.color.ink, GAP_TINY).apply {
        typeface = Typeface.MONOSPACE
        setTextIsSelectable(true)
    }

    /** A name above a value, as in "Requester" above a principal. */
    fun caption(text: String) = label(text, 14f, R.color.ink_soft, GAP).apply { typeface = medium }

    // Messages

    /** Something went wrong or needs attention: a frame, a sign and the words in a heavier weight. */
    fun alert(text: String): View = signed(text, R.color.ink, R.drawable.notice).apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }

    /** What must not be missed on this screen, such as a test registry: the screen's colours turned around. */
    fun banner(text: String): View = signed(text, R.color.on_ink, R.drawable.banner)

    /** A plain remark about what just happened, such as "You declined". */
    fun remark(text: String): View = card(body(text))

    /** One of a list of facts, with a tick in front. */
    fun fact(text: String): View = listed(R.drawable.ic_step_done, R.color.ink, text)

    /** One of a list of things the user could do, with a ring in front: nothing is ticked off yet. */
    fun option(text: String): View = listed(R.drawable.ic_step_waiting, R.color.ink_soft, text)

    /** Waiting for something: a turning circle and what is being waited for. [status] is read out when it changes. */
    fun busy(text: String): Pair<View, TextView> {
        val status = label(text, 16f, R.color.ink, 0).apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
        val line = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(SpinnerView(context), LinearLayout.LayoutParams(dp(24), dp(24)))
            addView(status.indent())
        }
        return line.gap(GAP_LARGE) to status
    }

    /** A large sign at the top of a screen that reports an outcome. The title next to it says the same in words. */
    fun sign(drawable: Int): View = icon(drawable, R.color.ink, 48)

    // Controls

    fun primaryButton(text: String, onClick: () -> Unit) = button(text, R.drawable.button_primary, R.color.on_ink, 52, onClick)

    fun secondaryButton(text: String, onClick: () -> Unit) = button(text, R.drawable.button_secondary, R.color.ink, 52, onClick)

    /** A quiet action, for the less likely choice. */
    fun textButton(text: String, onClick: () -> Unit) = button(text, R.drawable.button_text, R.color.ink, 48, onClick)

    fun field(label: String, hint: String = "", type: Int = InputType.TYPE_CLASS_TEXT, lines: Int = 1): Field {
        val input = EditText(context).apply {
            id = View.generateViewId()
            this.hint = hint
            // The keyboard must not learn passport data: no suggestion bar may keep it, the keyboard is asked not to
            // learn from what is typed (it may ignore that), and the autofill service is not offered the field.
            inputType = type or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or (if (lines > 1) InputType.TYPE_TEXT_FLAG_MULTI_LINE else 0)
            imeOptions = imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            minLines = lines
            gravity = Gravity.TOP or Gravity.START
            textSize = 16f
            setTextColor(color(R.color.ink))
            setHintTextColor(color(R.color.ink_soft))
            setBackgroundResource(R.drawable.field)
            minHeight = dp(52)
            setPadding(dp(16), dp(14), dp(16), dp(14))
        }
        val name = label(label, 14f, R.color.ink, 0).apply {
            typeface = medium
            labelFor = input.id
        }
        return Field(column(name, input.gap(GAP_TINY)).gap(GAP_LARGE), input)
    }

    fun switch(text: String, checked: Boolean, onChange: (Boolean) -> Unit) = Switch(context).apply {
        this.text = text
        textSize = 16f
        setTextColor(color(R.color.ink))
        isChecked = checked
        minHeight = dp(56)
        // The app's own groove and knob: on and off differ in shape, so they can be told apart without a colour.
        setTrackResource(R.drawable.switch_track)
        setThumbResource(R.drawable.switch_thumb)
        switchMinWidth = dp(56)
        background = null
        setOnCheckedChangeListener { _, on -> onChange(on) }
    }.gap(GAP_SMALL)

    /** A line that leads to another screen: its name, optionally what is there now, and a chevron. */
    fun link(text: String, value: String = "", onClick: () -> Unit): View = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        minimumHeight = dp(56)
        setBackgroundResource(R.drawable.button_text)
        isFocusable = true
        setOnClickListener { onClick() }
        addView(label(text, 16f, R.color.ink, 0), LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
        addView(label(value, 14f, R.color.ink_soft, 0), LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT))
        addView(icon(R.drawable.ic_chevron, R.color.ink_soft, 20), LinearLayout.LayoutParams(dp(20), dp(20)).apply { marginStart = dp(8) })
    }.gap(0)

    fun divider(top: Int = 0): View = View(context).apply { setBackgroundColor(color(R.color.line)) }.also {
        it.layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, dp(1)).apply { topMargin = dp(top) }
    }

    // Layout

    /** A grey panel that holds what belongs together. */
    fun card(vararg children: View): LinearLayout = column(*children).apply {
        setBackgroundResource(R.drawable.card)
        setPadding(dp(20), dp(20), dp(20), dp(20))
    }.gap(GAP_LARGE)

    /** Parts under each other. The first one needs no gap above it. */
    fun column(vararg children: View) = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        children.forEachIndexed { i, child ->
            if (child.layoutParams == null) child.gap(GAP)
            if (i == 0) (child.layoutParams as LinearLayout.LayoutParams).topMargin = 0
            addView(child)
        }
    }

    /** Parts next to each other. [weights] share the width; without them the last part takes what is left. */
    fun row(vararg children: View, weights: List<Float>? = null, top: Int = 0) = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        children.forEachIndexed { i, child ->
            val weight = weights?.get(i) ?: if (i == children.lastIndex) 1f else 0f
            val own = child.layoutParams as? LinearLayout.LayoutParams
            // A part of a fixed size (a sign) keeps it; the others are as wide as their weight or their content.
            val width = if (weight > 0f) 0 else own?.width?.takeIf { it > 0 } ?: WRAP_CONTENT
            val height = own?.height?.takeIf { it > 0 } ?: WRAP_CONTENT
            addView(child, LinearLayout.LayoutParams(width, height, weight).apply { marginStart = own?.marginStart ?: 0 })
        }
    }.gap(top)

    /**
     * A whole screen: the way back at the top, the title and the content in a scrolling column, and the actions fixed
     * at the bottom where the thumb is. [name] is what a screen reader says when the screen appears.
     */
    fun screen(name: String, onBack: (() -> Unit)?, content: List<View>, actions: List<View> = emptyList()): View {
        val column = column(*content.toTypedArray()).apply { setPadding(dp(GUTTER), dp(if (onBack == null) 32 else 4), dp(GUTTER), dp(32)) }
        return LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(color(R.color.paper))
            if (onBack != null) addView(backButton(onBack))
            addView(ScrollView(context).apply { addView(column) }, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
            if (actions.isNotEmpty()) addView(column(*actions.toTypedArray()).apply { setPadding(dp(GUTTER), dp(12), dp(GUTTER), dp(20)) })
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) accessibilityPaneTitle = name
        }
    }

    fun backButton(onBack: () -> Unit, tint: Int = R.color.ink): View = ImageButton(context).apply {
        setImageDrawable(context.getDrawable(R.drawable.ic_back)!!.mutate().apply { isAutoMirrored = true })
        imageTintList = ColorStateList.valueOf(color(tint))
        setBackgroundResource(borderlessRipple())
        contentDescription = text(R.string.back)
        setOnClickListener { onBack() }
    }.also {
        it.layoutParams = LinearLayout.LayoutParams(dp(48), dp(48)).apply {
            marginStart = dp(GUTTER - 12)
            topMargin = dp(4)
        }
    }

    fun icon(drawable: Int, tint: Int, size: Int) = ImageView(context).apply {
        setImageResource(drawable)
        imageTintList = ColorStateList.valueOf(color(tint))
        // A sign never stands alone: the words beside it say the same.
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        layoutParams = LinearLayout.LayoutParams(dp(size), dp(size))
    }

    /**
     * The photo a document keeps (a small JPEG, 3:4), [width] dp wide. It is decoded from memory and never cached or
     * saved; null if the bytes are not a picture. [description] is what a screen reader says.
     */
    fun photo(jpeg: ByteArray, width: Int, description: String): ImageView? {
        val picture = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size) ?: return null
        return ImageView(context).apply {
            setImageBitmap(picture)
            scaleType = ImageView.ScaleType.CENTER_CROP
            contentDescription = description
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
            layoutParams = LinearLayout.LayoutParams(dp(width), dp(width * 4 / 3))
        }
    }

    /** Sets the gap above a part. */
    fun <T : View> T.gap(top: Int): T = apply {
        layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(top) }
    }

    private fun <T : View> T.indent(): T = apply {
        layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { marginStart = dp(12) }
    }

    private fun label(text: String, size: Float, color: Int, top: Int) = TextView(context).apply {
        this.text = text
        textSize = size
        setTextColor(color(color))
        setLineSpacing(0f, 1.25f)
    }.gap(top)

    private fun listed(sign: Int, tint: Int, text: String): View = row(icon(sign, tint, 20), label(text, 16f, R.color.ink, 0).indent(), top = GAP)

    private fun signed(text: String, color: Int, background: Int): View = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        setBackgroundResource(background)
        setPadding(dp(16), dp(14), dp(16), dp(14))
        addView(icon(R.drawable.ic_alert, color, 24))
        addView(label(text, 16f, color, 0).apply { typeface = medium }, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = dp(12) })
    }.gap(GAP_LARGE)

    private fun button(text: String, background: Int, color: Int, height: Int, onClick: () -> Unit) = Button(context).apply {
        this.text = text
        isAllCaps = false
        textSize = 16f
        typeface = medium
        letterSpacing = 0f
        setTextColor(color(color))
        setBackgroundResource(background)
        // The framework's button lifts when pressed; this design is flat.
        stateListAnimator = null
        minHeight = dp(height)
        minimumHeight = dp(height)
        setPadding(dp(20), dp(12), dp(20), dp(12))
        setOnClickListener { onClick() }
    }.gap(GAP)

    private fun markAsHeading(view: View) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) view.isAccessibilityHeading = true
    }

    private fun borderlessRipple(): Int = TypedValue().also {
        context.theme.resolveAttribute(android.R.attr.selectableItemBackgroundBorderless, it, true)
    }.resourceId

    companion object {
        const val GUTTER = 24
        const val GAP_TINY = 4
        const val GAP_SMALL = 8
        const val GAP = 12
        const val GAP_LARGE = 16
        const val GAP_SECTION = 32
    }
}
