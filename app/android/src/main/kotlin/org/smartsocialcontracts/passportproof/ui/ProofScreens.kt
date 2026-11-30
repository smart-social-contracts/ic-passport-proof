package org.smartsocialcontracts.passportproof.ui

import android.graphics.Typeface
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import org.smartsocialcontracts.passportproof.R
import org.smartsocialcontracts.passportproof.core.progress.StepState
import org.smartsocialcontracts.passportproof.core.progress.StepStatus

/**
 * The user wants the document remembered, under [nickname], with or without the holder's name and the key that opens its
 * chip, and with or without the chip's files that let it answer without the chip ([answerWithoutChip], off unless the
 * user turns it on). [showPhoto] is only ever set when a passport is added: the photo was asked for in the same read.
 */
class Remember(val nickname: String, val showName: Boolean, val keepChipKey: Boolean, val answerWithoutChip: Boolean, val showPhoto: Boolean = false)

class ProveActions(
    /** With what to remember, or null to remember nothing. */
    val start: (Remember?) -> Unit,
    /** Set when My documents stayed locked: go on as if nothing were remembered. */
    val startWithout: (() -> Unit)?,
    val cancel: () -> Unit,
    val back: () -> Unit,
)

/**
 * The document is read: say what the chip did, and ask whether to remember the document. [known] is the nickname of
 * the remembered document this is, once My documents is open; [notChosen] the nickname of the one the user picked when
 * another was read. Remembering needs a screen lock ([canRemember]).
 */
fun proveScreen(ui: Ui, chipSays: String, known: String?, notChosen: String?, canRemember: Boolean, actions: ProveActions): View {
    val content = mutableListOf<View>(
        ui.title(ui.text(R.string.prove_title)),
        ui.body(ui.text(R.string.prove_read) + " " + chipSays),
        ui.body(ui.text(R.string.prove_local)),
    )
    notChosen?.let { content.add(ui.alert(ui.text(R.string.prove_not_chosen, it))) }
    if (actions.startWithout != null) content.add(ui.alert(ui.text(R.string.prove_locked)))

    var remember: () -> Remember? = { null }
    when {
        known != null -> content.add(ui.remark(ui.text(R.string.prove_known, known)))
        !canRemember -> content.add(ui.note(ui.text(R.string.prove_no_lock)))
        else -> {
            val nickname = ui.field(ui.text(R.string.document_nickname), ui.text(R.string.document_nickname_hint))
            val showName = ui.switch(ui.text(R.string.document_show_name), checked = false) {}
            val keepKey = ui.switch(ui.text(R.string.document_keep_key), checked = true) {}
            val withoutChip = ui.switch(ui.text(R.string.document_without_chip), checked = false) {}
            val more = ui.column(
                nickname.view, showName, keepKey, ui.note(ui.text(R.string.document_key_on)), withoutChip, ui.note(ui.text(R.string.document_without_chip_note)),
            ).apply { visibility = View.GONE }
            val wanted = ui.switch(ui.text(R.string.prove_remember), checked = false) { on -> more.visibility = if (on) View.VISIBLE else View.GONE }
            content.add(ui.card(wanted, more, ui.note(ui.text(R.string.prove_remember_note))))
            remember = { if (wanted.isChecked) Remember(nickname.input.text.toString().trim(), showName.isChecked, keepKey.isChecked, withoutChip.isChecked) else null }
        }
    }
    val buttons = listOfNotNull(
        ui.primaryButton(ui.text(R.string.prove_start)) { actions.start(remember()) },
        actions.startWithout?.let { ui.secondaryButton(ui.text(R.string.prove_start_without), it) },
        ui.textButton(ui.text(R.string.cancel), actions.cancel),
    )
    return ui.screen(ui.text(R.string.prove_title), actions.back, content, buttons)
}

class WithoutChipActions(val start: () -> Unit, val readChip: () -> Unit, val cancel: () -> Unit, val back: () -> Unit)

/**
 * A remembered document is about to answer from what the phone keeps of it, without its chip: the user's consent to
 * that. The screen says that the chip will not be read, for whom ([label], the requester's own) and what the proof will
 * therefore say about the chip ([hasChipKey]: the registry will record `aa_skipped`, else `none_unsupported`), and
 * offers to read the chip instead. [mustReadChip] is why the document cannot answer so after all: then reading the chip
 * is the only way on.
 */
fun withoutChipScreen(ui: Ui, document: String, label: String, hasChipKey: Boolean, mustReadChip: String?, actions: WithoutChipActions): View {
    val cancel = ui.textButton(ui.text(R.string.cancel), actions.cancel)
    if (mustReadChip != null) {
        val content = listOf(ui.title(ui.text(R.string.scan_title)), ui.alert(mustReadChip))
        return ui.screen(ui.text(R.string.scan_title), actions.back, content, listOf(ui.primaryButton(ui.text(R.string.scan_title), actions.readChip), cancel))
    }
    val content = listOf(
        ui.title(ui.text(R.string.without_chip_title)),
        ui.lead(ui.text(R.string.without_chip_lead, document, label)),
        ui.section(ui.text(R.string.consent_chip)),
        ui.body(ui.text(if (hasChipKey) R.string.without_chip_key else R.string.chip_none)),
    )
    val buttons = listOf(
        ui.primaryButton(ui.text(R.string.without_chip_start), actions.start),
        ui.secondaryButton(ui.text(R.string.without_chip_read), actions.readChip),
        cancel,
    )
    return ui.screen(ui.text(R.string.without_chip_title), actions.back, content, buttons)
}

/**
 * The proof being made, step by step: each step by name, how long it took or has taken, and for the proofs how long
 * they may take. [show] is called whenever a step changes and once a second; the line at the top changes only with the
 * step, and a screen reader says it then.
 */
class ProvingScreen(private val ui: Ui, private val words: Words) {
    private val now = ui.lead("").apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
    private val list = ui.column()
    private var rows = emptyList<Row>()

    val view: View = ui.screen(
        ui.text(R.string.proving_title),
        onBack = null,
        content = listOf(ui.title(ui.text(R.string.proving_title)), now, ui.card(list), ui.note(ui.text(R.string.proving_note))),
    )

    fun show(steps: List<StepState>) {
        if (steps.size != rows.size) {
            list.removeAllViews()
            rows = steps.map { Row() }
            rows.forEachIndexed { i, row -> list.addView(row.view, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, WRAP_CONTENT).apply { topMargin = if (i == 0) 0 else ui.dp(Ui.GAP_LARGE) }) }
        }
        steps.zip(rows).forEach { (step, row) -> row.show(step) }
        val running = steps.indexOfFirst { it.status == StepStatus.RUNNING }
        if (running >= 0) say(steps[running], running + 1, steps.size)
    }

    /** The line a screen reader announces. Set only when it changes, so that the ticking clock is not read out. */
    private fun say(step: StepState, number: Int, of: Int) {
        val name = words.of(step.step)
        val line = step.estimateMillis?.let { ui.text(R.string.step_now_about, number, of, name, words.duration(it)) } ?: ui.text(R.string.step_now, number, of, name)
        if (now.text.toString() != line) now.text = line
    }

    private inner class Row {
        private val done = ui.icon(R.drawable.ic_step_done, R.color.ink, SIGN)
        private val waiting = ui.icon(R.drawable.ic_step_waiting, R.color.edge, SIGN)
        private val running = SpinnerView(ui.context)
        private val name = TextView(ui.context).apply { textSize = 16f }
        private val time = TextView(ui.context).apply {
            textSize = 14f
            setTextColor(ui.color(R.color.ink_soft))
        }
        private val sign = FrameLayout(ui.context).apply {
            listOf(done, waiting, running).forEach { addView(it, FrameLayout.LayoutParams(ui.dp(SIGN), ui.dp(SIGN))) }
        }
        private val nameAndTime = LinearLayout(ui.context).apply {
            orientation = LinearLayout.VERTICAL
            addView(name)
            addView(time)
        }
        val view = LinearLayout(ui.context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            // One thing for a screen reader: the step, its state and its time together.
            isFocusable = true
            addView(sign)
            addView(nameAndTime, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = ui.dp(Ui.GAP_LARGE) })
        }

        fun show(step: StepState) {
            val title = words.of(step.step)
            val about = step.estimateMillis?.let(words::duration)
            val took = words.duration(step.elapsedMillis)
            // A download says how far it is, not how long it may take: that is the network's to know.
            val fetched = step.download?.let { ui.text(R.string.step_bytes, words.megabytes(it.doneBytes), words.megabytes(it.totalBytes)) }
            done.visibility = visibleIf(step.status == StepStatus.DONE)
            waiting.visibility = visibleIf(step.status == StepStatus.WAITING)
            running.visibility = visibleIf(step.status == StepStatus.RUNNING)
            name.text = title
            name.typeface = if (step.status == StepStatus.RUNNING) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
            name.setTextColor(ui.color(if (step.status == StepStatus.WAITING) R.color.ink_soft else R.color.ink))
            time.text = when (step.status) {
                StepStatus.DONE -> took
                StepStatus.RUNNING -> fetched ?: if (about == null) took else ui.text(R.string.step_of_about, took, about)
                StepStatus.WAITING -> if (about == null) "" else ui.text(R.string.step_about, about)
            }
            time.visibility = if (time.text.isEmpty()) View.GONE else View.VISIBLE
            view.contentDescription = when (step.status) {
                StepStatus.DONE -> ui.text(R.string.step_is_done, title, took)
                StepStatus.RUNNING -> ui.text(R.string.step_is_running, title, time.text)
                StepStatus.WAITING -> ui.text(R.string.step_is_waiting, title)
            }
        }

        private fun visibleIf(shown: Boolean) = if (shown) View.VISIBLE else View.INVISIBLE
    }

    private companion object {
        const val SIGN = 24
    }
}

/** The proof was not made: why, whether anything was sent, and the ways on. */
fun failureScreen(ui: Ui, failure: Failure, maybeSent: Boolean, onRetry: () -> Unit, onHome: () -> Unit, onBack: () -> Unit): View {
    val content = listOfNotNull(
        ui.sign(R.drawable.ic_alert),
        with(ui) { title(text(R.string.failure_title)).gap(Ui.GAP_LARGE) },
        ui.alert(failure.text),
        ui.body(ui.text(if (maybeSent) R.string.failure_maybe_sent else R.string.failure_nothing_sent)),
        failure.detail?.let { ui.section(ui.text(R.string.technical_detail)) },
        failure.detail?.let(ui::mono),
    )
    val buttons = listOf(ui.primaryButton(ui.text(R.string.try_again), onRetry), ui.textButton(ui.text(R.string.home), onHome))
    return ui.screen(ui.text(R.string.failure_title), onBack, content, buttons)
}

/**
 * A document the app cannot prove yet: what that means, what the user can do, and the technical details to pass on.
 * [found] is the app's own finding, which names the algorithm; [details] is what [onCopy] puts on the clipboard, shown
 * in full so that the user sees exactly what they would send.
 */
fun unsupportedScreen(ui: Ui, found: String, details: String, onCopy: () -> Unit, onHome: () -> Unit, onBack: () -> Unit): View {
    val copied = ui.note("").apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
    val content = listOf(
        ui.sign(R.drawable.ic_alert),
        with(ui) { title(text(R.string.unsupported_title)).gap(Ui.GAP_LARGE) },
        ui.body(ui.text(R.string.unsupported_meaning)),
        ui.section(ui.text(R.string.unsupported_do)),
        ui.option(ui.text(R.string.unsupported_do_other)),
        ui.option(ui.text(R.string.unsupported_do_update)),
        ui.option(ui.text(R.string.unsupported_do_report)),
        ui.section(ui.text(R.string.unsupported_found)),
        ui.body(found),
        ui.section(ui.text(R.string.unsupported_details)),
        ui.note(ui.text(R.string.unsupported_details_note)),
        ui.card(ui.mono(details)),
        copied,
    )
    val copy = ui.primaryButton(ui.text(R.string.unsupported_copy)) {
        onCopy()
        copied.text = ui.text(R.string.unsupported_copied)
    }
    return ui.screen(ui.text(R.string.unsupported_title), onBack, content, listOf(copy, ui.textButton(ui.text(R.string.home), onHome)))
}

/**
 * The way back to the requester after an answer: the [host] of the request's return link, as it stands in the link, and
 * what opens the link. Nothing vouches for the link, so the button shows the host and not only the requester's label.
 */
class ReturnTo(val host: String, val open: () -> Unit)

/**
 * The registry accepted the proof. [label] is the requester's own label, quoted as theirs. [returnTo] is set when the
 * request carries a return link that passed the app's check: the button then names the label and, under it, the host.
 */
fun doneScreen(ui: Ui, label: String, test: Boolean, sees: List<String>, chipSays: String, identifier: String, inHistory: Boolean, returnTo: ReturnTo?, onHome: () -> Unit): View {
    val content = listOfNotNull(
        if (test) ui.banner(ui.text(R.string.test_registry)) else null,
        ui.sign(R.drawable.ic_done),
        with(ui) { title(text(if (test) R.string.done_test_title else R.string.done_title)).gap(Ui.GAP_LARGE) },
        ui.lead(ui.text(R.string.done_back_to, label)),
        ui.section(ui.text(R.string.result_sees)),
    ) + sees.map(ui::fact) + listOfNotNull(
        ui.section(ui.text(R.string.result_chip)),
        ui.body(chipSays),
        ui.note(ui.text(R.string.result_identifier, identifier)).apply { (layoutParams as LinearLayout.LayoutParams).topMargin = ui.dp(Ui.GAP_SECTION) },
        if (inHistory) ui.note(ui.text(R.string.result_in_history)) else null,
    )
    val buttons = listOfNotNull(
        returnTo?.let { ui.note(ui.text(R.string.done_return_note)) },
        returnTo?.let { ui.primaryButton(ui.text(R.string.done_return, label) + "\n" + it.host, it.open) },
        if (returnTo == null) ui.primaryButton(ui.text(R.string.home), onHome) else ui.textButton(ui.text(R.string.home), onHome),
    )
    return ui.screen(ui.text(R.string.done_title), onBack = null, content = content, actions = buttons)
}
