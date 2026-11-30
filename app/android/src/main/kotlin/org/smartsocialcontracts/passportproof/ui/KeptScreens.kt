package org.smartsocialcontracts.passportproof.ui

import android.graphics.Typeface
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import org.smartsocialcontracts.passportproof.R
import org.smartsocialcontracts.passportproof.core.documents.RememberedDocument
import org.smartsocialcontracts.passportproof.core.history.HistoryEntry

// The screens for what the phone keeps: the history of what was shared, and the remembered documents.

class HistoryActions(val keep: (Boolean) -> Unit, val delete: (HistoryEntry) -> Unit, val deleteAll: () -> Unit, val back: () -> Unit)

/** What this phone shared and with whom, newest first, with the switch that turns the history on and off. */
fun historyScreen(ui: Ui, words: Words, on: Boolean, entries: List<HistoryEntry>, actions: HistoryActions): View {
    val content = mutableListOf<View>(
        ui.title(ui.text(R.string.home_history)),
        ui.lead(ui.text(R.string.history_lead)),
        ui.switch(ui.text(R.string.history_switch), on, actions.keep),
    )
    if (!on) content.add(ui.note(ui.text(R.string.history_is_off)))
    if (entries.isEmpty() && on) content.add(ui.note(ui.text(R.string.history_empty)))
    entries.forEach { content.add(historyCard(ui, words, it, actions.delete)) }
    val buttons = if (entries.isEmpty()) emptyList() else listOf(ui.secondaryButton(ui.text(R.string.delete_all), actions.deleteAll))
    return ui.screen(ui.text(R.string.home_history), actions.back, content, buttons)
}

private fun historyCard(ui: Ui, words: Words, entry: HistoryEntry, onDelete: (HistoryEntry) -> Unit): View {
    val time = words.time(entry.timeMs)
    val delete = ui.textButton(ui.text(R.string.delete)) { onDelete(entry) }.apply {
        // Several entries have a button that says "Delete": a screen reader needs to say which one each deletes.
        contentDescription = ui.text(R.string.history_delete_entry, time)
        gravity = Gravity.CENTER_VERTICAL or Gravity.START
        setPadding(0, paddingTop, paddingRight, paddingBottom)
    }
    return ui.card(
        *listOfNotNull(
            ui.body("“${entry.label}”").apply { typeface = Typeface.DEFAULT_BOLD },
            ui.note(listOfNotNull(time, words.of(entry.outcome), if (entry.test) ui.text(R.string.history_test) else null).joinToString(" · ")),
            ui.caption(ui.text(R.string.history_asked)),
        ).toTypedArray(),
        *words.asked(entry.query).map { with(ui) { note(it).gap(Ui.GAP_TINY) } }.toTypedArray(),
        ui.caption(ui.text(R.string.requester)),
        ui.mono(entry.requester),
        ui.caption(ui.text(R.string.service_canister)),
        ui.mono(entry.registry),
        delete,
    )
}

class DocumentActions(
    /** Read a passport to add it. Null on a phone without a screen lock, where nothing can be kept. */
    val add: (() -> Unit)?,
    val showName: (RememberedDocument, Boolean) -> Unit,
    val keepChipKey: (RememberedDocument, Boolean) -> Unit,
    val rename: (RememberedDocument) -> Unit,
    val delete: (RememberedDocument) -> Unit,
    val deleteAll: () -> Unit,
    val back: () -> Unit,
)

/**
 * The remembered documents, shown only after the user confirmed the screen lock. Each shows its nickname, the issuing
 * country, the expiry date and the end of the number, and the holder's name only where the user turned that on.
 * [usable] is false on a phone without a screen lock. [kept] counts everything that is stored, which can be more than
 * can be shown: a record whose key went with a removed screen lock cannot be opened any more, but it can be deleted,
 * so "Delete all" is offered whenever anything is kept.
 */
fun documentsScreen(ui: Ui, words: Words, documents: List<RememberedDocument>, usable: Boolean, kept: Int, actions: DocumentActions): View {
    val content = mutableListOf<View>(ui.title(ui.text(R.string.home_documents)), ui.lead(ui.text(R.string.documents_lead)))
    if (!usable) content.add(ui.alert(ui.text(R.string.documents_no_lock)))
    if (kept > documents.size) content.add(ui.alert(ui.text(R.string.documents_unreadable)))
    if (kept == 0 && usable) content.add(ui.note(ui.text(R.string.documents_empty)))
    documents.forEach { document ->
        val name = nameOf(ui, document)
        val line = listOfNotNull(
            ui.switch(ui.text(R.string.document_show_name), document.showName) { on -> actions.showName(document, on) },
            if (document.showName && document.name == null) ui.note(ui.text(R.string.document_name_later)) else null,
            ui.switch(ui.text(R.string.document_keep_key), document.keepChipKey) { on -> actions.keepChipKey(document, on) },
            ui.note(ui.text(keyNote(document))),
            ui.row(
                ui.textButton(ui.text(R.string.document_rename)) { actions.rename(document) },
                ui.textButton(ui.text(R.string.delete)) { actions.delete(document) }.apply { contentDescription = ui.text(R.string.document_delete, name) },
                weights = listOf(1f, 1f),
            ),
        )
        content.add(ui.card(summary(ui, words, document), *line.toTypedArray()))
    }
    val buttons = listOfNotNull(
        actions.add?.let { ui.primaryButton(ui.text(R.string.documents_add), it) },
        if (kept == 0) null else ui.secondaryButton(ui.text(R.string.delete_all), actions.deleteAll),
    )
    return ui.screen(ui.text(R.string.home_documents), actions.back, content, buttons)
}

/**
 * A passport was read to be added to My documents, without a request: ask for a nickname and whether to show the
 * name, and say that nothing is sent now. [known] is the nickname under which this passport is in the list already;
 * [problem] is why it could not be added.
 */
fun addDocumentScreen(ui: Ui, known: String?, problem: String?, onAdd: (Remember) -> Unit, onCancel: () -> Unit): View {
    val content = mutableListOf<View>(ui.title(ui.text(R.string.documents_add)), ui.body(ui.text(R.string.prove_read)))
    problem?.let { content.add(ui.alert(it)) }
    if (known != null) {
        content.add(ui.remark(ui.text(R.string.add_already, known)))
        return ui.screen(ui.text(R.string.documents_add), onCancel, content, listOf(ui.primaryButton(ui.text(R.string.home_documents), onCancel)))
    }
    val nickname = ui.field(ui.text(R.string.document_nickname), ui.text(R.string.document_nickname_hint))
    val showName = ui.switch(ui.text(R.string.document_show_name), checked = false) {}
    val keepKey = ui.switch(ui.text(R.string.document_keep_key), checked = true) {}
    content.add(ui.card(nickname.view, showName, keepKey, ui.note(ui.text(R.string.document_key_on)), ui.note(ui.text(R.string.add_kept))))
    content.add(ui.body(ui.text(R.string.add_later)))
    val buttons = listOf(
        ui.primaryButton(ui.text(R.string.add_save)) { onAdd(Remember(nickname.input.text.toString().trim(), showName.isChecked, keepKey.isChecked)) },
        ui.textButton(ui.text(R.string.cancel), onCancel),
    )
    return ui.screen(ui.text(R.string.documents_add), onCancel, content, buttons)
}

/** Which remembered document the user is about to read: tapping one chooses it. */
fun documentPickerScreen(ui: Ui, words: Words, documents: List<RememberedDocument>, onPick: (RememberedDocument) -> Unit, onBack: () -> Unit): View {
    val cards = documents.map { document ->
        ui.card(summary(ui, words, document)).apply {
            isFocusable = true
            setOnClickListener { onPick(document) }
        }
    }
    return ui.screen(ui.text(R.string.documents_which), onBack, listOf<View>(ui.title(ui.text(R.string.documents_which))) + cards)
}

/** A new nickname for a remembered document. */
fun renameScreen(ui: Ui, document: RememberedDocument, onSave: (String) -> Unit, onBack: () -> Unit): View {
    val nickname = ui.field(ui.text(R.string.document_nickname), ui.text(R.string.document_nickname_hint))
    nickname.input.setText(document.nickname)
    val save = ui.primaryButton(ui.text(R.string.document_save)) { onSave(nickname.input.text.toString().trim()) }
    return ui.screen(ui.text(R.string.document_rename), onBack, listOf(ui.title(ui.text(R.string.document_rename)), nickname.view), listOf(save))
}

/** What the switch of a document means right now: the key is kept, or will be at the next typed read, or is not kept. */
private fun keyNote(document: RememberedDocument) = when {
    document.chipKey != null -> R.string.document_key_on
    document.keepChipKey -> R.string.document_key_later
    else -> R.string.document_key_off
}

private fun nameOf(ui: Ui, document: RememberedDocument) = document.nickname.ifEmpty { ui.text(R.string.document_unnamed) }

/**
 * What a document shows of itself: a plain figure where the photo will be (the app does not read the photo yet), the
 * nickname, the holder's name if the user turned it on, the country, the expiry date and the end of the number.
 */
private fun summary(ui: Ui, words: Words, document: RememberedDocument): View {
    val facts = ui.column(
        *listOfNotNull(
            ui.body(nameOf(ui, document)).apply { typeface = Typeface.DEFAULT_BOLD },
            document.name?.let { with(ui) { body(it).gap(Ui.GAP_TINY) } },
            with(ui) { note(text(R.string.document_issued_by, words.country(document.country))).gap(Ui.GAP_TINY) },
            with(ui) { note(text(R.string.document_expires, words.zoneDate(document.expiry))).gap(Ui.GAP_TINY) },
            ui.mono(ui.text(R.string.number_tail, document.numberTail)).apply { contentDescription = ui.text(R.string.document_number_ends, document.numberTail) },
        ).toTypedArray(),
    )
    facts.layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT).apply { marginStart = ui.dp(Ui.GAP_LARGE) }
    val photo = ui.icon(R.drawable.ic_avatar, R.color.ink_soft, 48).apply {
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
        contentDescription = ui.text(R.string.document_no_photo)
    }
    return ui.row(photo, facts, top = 0)
}
