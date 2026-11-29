package org.smartsocialcontracts.passportproof.ui

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.DashPathEffect
import android.graphics.Paint
import android.graphics.RectF
import android.os.Build
import android.os.SystemClock
import android.view.View
import android.widget.LinearLayout
import org.smartsocialcontracts.passportproof.R
import org.smartsocialcontracts.passportproof.nfc.AntennaSpot

/**
 * The sign for "working": an arc that turns. Drawn here instead of taken from the framework's ProgressBar, so that it is
 * ink on every phone and in both themes. It stands still where the user has turned animations off. The words beside it
 * say what is being waited for, so a screen reader passes it by.
 */
class SpinnerView(context: Context) : View(context) {
    private val arc = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = context.getColor(R.color.ink)
        style = Paint.Style.STROKE
        strokeWidth = 2.5f * resources.displayMetrics.density
        strokeCap = Paint.Cap.ROUND
    }
    private val box = RectF()

    init {
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    override fun onDraw(canvas: Canvas) {
        box.set(arc.strokeWidth, arc.strokeWidth, width - arc.strokeWidth, height - arc.strokeWidth)
        val turning = Build.VERSION.SDK_INT < Build.VERSION_CODES.O || ValueAnimator.areAnimatorsEnabled()
        val angle = if (turning) (SystemClock.uptimeMillis() % TURN_MILLIS) * 360f / TURN_MILLIS else 0f
        canvas.drawArc(box, angle - 90f, 270f, false, arc)
        if (turning) postInvalidateOnAnimation()
    }

    private companion object {
        const val TURN_MILLIS = 1200L
    }
}

/**
 * Shows where to hold the passport: the phone as the user sees it, and a mark where its NFC antenna sits behind the
 * screen. With [spot] it is this phone's own antenna and proportions (Android 14 and later can tell); without, a phone
 * with the passport at the middle of its back, which is right for most. [description] says the same in words.
 */
class NfcGuideView(context: Context, private val spot: AntennaSpot?, description: String) : View(context) {
    private val density = resources.displayMetrics.density
    private val line = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = context.getColor(R.color.ink)
        style = Paint.Style.STROKE
        strokeWidth = 2 * density
    }
    private val dashed = Paint(line).apply {
        color = context.getColor(R.color.edge)
        pathEffect = DashPathEffect(floatArrayOf(6 * density, 5 * density), 0f)
    }
    private val fill = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = context.getColor(R.color.ink) }
    private val panel = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = context.getColor(R.color.surface) }

    init {
        contentDescription = description
        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, (HEIGHT_DP * density).toInt()).apply { topMargin = (16 * density).toInt() }
    }

    override fun onDraw(canvas: Canvas) {
        val radius = 14 * density
        canvas.drawRoundRect(RectF(0f, 0f, width.toFloat(), height.toFloat()), radius, radius, panel)

        val phoneHeight = height - 32 * density
        val phoneWidth = phoneHeight * (spot?.aspect ?: TYPICAL_ASPECT)
        val phone = RectF((width - phoneWidth) / 2, 16 * density, (width + phoneWidth) / 2, 16 * density + phoneHeight)
        val x = phone.left + phoneWidth * (spot?.x ?: 0.5f)
        val y = phone.top + phoneHeight * (spot?.y ?: 0.5f)

        // The passport, behind the phone, centred on the antenna: wider than the phone, so its edges show.
        val passport = RectF(x - phoneWidth * 0.95f, y - phoneHeight * 0.3f, x + phoneWidth * 0.95f, y + phoneHeight * 0.3f)
        canvas.drawRoundRect(passport, 6 * density, 6 * density, dashed)
        canvas.drawRoundRect(phone, phoneWidth * 0.14f, phoneWidth * 0.14f, panel)
        canvas.drawRoundRect(phone, phoneWidth * 0.14f, phoneWidth * 0.14f, line)

        canvas.drawCircle(x, y, 5 * density, fill)
        canvas.drawCircle(x, y, 12 * density, line)
        canvas.drawCircle(x, y, 20 * density, dashed)
    }

    private companion object {
        const val HEIGHT_DP = 200

        /** Width to height of a phone of today, for the drawing when the phone does not say its own. */
        const val TYPICAL_ASPECT = 0.47f
    }
}

/**
 * The frame over the camera picture in which the thing to read must lie, with the rest of the picture shaded. The
 * frame is given as fractions of the view, so that it is the same region the reader looks at.
 */
class FrameGuideView(context: Context, private val frame: (width: Float, height: Float) -> RectF, description: String) : View(context) {
    private val line = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = context.getColor(R.color.camera_text)
        style = Paint.Style.STROKE
        strokeWidth = 2 * resources.displayMetrics.density
    }
    private val shade = Paint().apply { color = context.getColor(R.color.camera_veil) }

    init {
        contentDescription = description
    }

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat()
        val h = height.toFloat()
        val inside = frame(w, h)
        canvas.drawRect(0f, 0f, w, inside.top, shade)
        canvas.drawRect(0f, inside.bottom, w, h, shade)
        canvas.drawRect(0f, inside.top, inside.left, inside.bottom, shade)
        canvas.drawRect(inside.right, inside.top, w, inside.bottom, shade)
        val radius = 12 * resources.displayMetrics.density
        canvas.drawRoundRect(inside, radius, radius, line)
    }

    companion object {
        /** The band the zone reader cuts out of a frame (FrameCrop): the middle of the picture, nearly its whole width. */
        val ZONE = { w: Float, h: Float -> RectF(w * 0.04f, h * 0.30f, w * 0.96f, h * 0.70f) }

        /** A square in the middle for a QR code, clear of the words above and the button below. The whole picture is searched; the square only says where to aim. */
        val CODE = { w: Float, h: Float -> (minOf(w, h) * 0.26f).let { half -> RectF(w / 2 - half, h / 2 - half, w / 2 + half, h / 2 + half) } }
    }
}
