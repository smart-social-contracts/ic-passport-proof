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
    /** Turning it off deletes the chip's files the document keeps at once. */
    val answerWithoutChip: (RememberedDocument, Boolean) -> Unit,
    /** Turning it off deletes the stored photo at once. */
    val showPhoto: (RememberedDocument, Boolean) -> Unit,
    /** Read the chip now for the photo the user asked to see. */
    val readPhoto: (RememberedDocument) -> Unit,
    /** The document's own screen, with the photo larger. */
    val open: (RememberedDocument) -> Unit,
    val rename: (RememberedDocument) -> Unit,
    val delete: (RememberedDocument) -> Unit,
    val deleteAll: () -> Unit,
    val back: () -> Unit,
)

/**
 * The remembered documents, shown only after the user confirmed the screen lock. Each shows its nickname, the issuing
 * country, the expiry date and the end of the number, and the holder's name and photo only where the user turned them
 * on. [usable] is false on a phone without a screen lock. [kept] counts everything that is stored, which can be more than
 * can be shown: a record whose key went with a removed screen lock cannot be opened any more, but it can be deleted,
 * so "Delete all" is offered whenever anything is kept. [remark] says what came of the last thing the user did.
 */
fun documentsScreen(ui: Ui, words: Words, documents: List<RememberedDocument>, usable: Boolean, kept: Int, remark: String?, actions: DocumentActions): View {
    val content = mutableListOf<View>(ui.title(ui.text(R.string.home_documents)), ui.lead(ui.text(R.string.documents_lead)))
    remark?.let { content.add(ui.alert(it)) }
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
            ui.switch(ui.text(R.string.document_without_chip), document.answerWithoutChip) { on -> actions.answerWithoutChip(document, on) },
            // Turned on after the document was remembered, there is nothing to answer from yet: DG1 is not on the phone.
            ui.note(ui.text(if (document.answerWithoutChip && document.chipFiles == null) R.string.document_without_chip_later else R.string.document_without_chip_note)),
            ui.switch(ui.text(R.string.document_show_photo), document.showPhoto) { on -> actions.showPhoto(document, on) },
            if (document.photoPending) ui.note(ui.text(R.string.document_photo_later)) else null,
            if (document.photoPending) ui.secondaryButton(ui.text(R.string.document_read_photo)) { actions.readPhoto(document) } else null,
            ui.row(
                ui.textButton(ui.text(R.string.document_rename)) { actions.rename(document) },
                ui.textButton(ui.text(R.string.delete)) { actions.delete(document) }.apply { contentDescription = ui.text(R.string.document_delete, name) },
                weights = listOf(1f, 1f),
            ),
        )
        content.add(ui.card(summary(ui, words, document, onPhoto = { actions.open(document) }), *line.toTypedArray()))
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
fun addDocumentScreen(ui: Ui, known: String?, photo: PhotoRead, problem: String?, onAdd: (Remember) -> Unit, onCancel: () -> Unit): View {
    val content = mutableListOf<View>(ui.title(ui.text(R.string.documents_add)), ui.body(ui.text(R.string.prove_read)))
    problem?.let { content.add(ui.alert(it)) }
    if (known != null) {
        content.add(ui.remark(ui.text(R.string.add_already, known)))
        if (photo != PhotoRead.NOT_ASKED) content.add(ui.note(ui.text(R.string.add_already_photo)))
        return ui.screen(ui.text(R.string.documents_add), onCancel, content, listOf(ui.primaryButton(ui.text(R.string.home_documents), onCancel)))
    }
    val nickname = ui.field(ui.text(R.string.document_nickname), ui.text(R.string.document_nickname_hint))
    val showName = ui.switch(ui.text(R.string.document_show_name), checked = false) {}
    val keepKey = ui.switch(ui.text(R.string.document_keep_key), checked = true) {}
    val withoutChip = ui.switch(ui.text(R.string.document_without_chip), checked = false) {}
    content.add(
        ui.card(
            nickname.view, showName, keepKey, ui.note(ui.text(R.string.document_key_on)), withoutChip, ui.note(ui.text(R.string.document_without_chip_note)),
            ui.note(ui.text(R.string.add_kept)),
        ),
    )
    when (photo) {
        PhotoRead.NOT_ASKED -> {}
        PhotoRead.READ -> content.add(ui.remark(ui.text(R.string.add_photo_read)))
        PhotoRead.FAILED -> content.add(ui.alert(ui.text(R.string.add_photo_failed)))
    }
    content.add(ui.body(ui.text(R.string.add_later)))
    val buttons = listOf(
        ui.primaryButton(ui.text(R.string.add_save)) {
            onAdd(Remember(nickname.input.text.toString().trim(), showName.isChecked, keepKey.isChecked, withoutChip.isChecked, showPhoto = photo != PhotoRead.NOT_ASKED))
        },
        ui.textButton(ui.text(R.string.cancel), onCancel),
    )
    return ui.screen(ui.text(R.string.documents_add), onCancel, content, buttons)
}

/** The document's own screen: the photo as large as the app keeps it, and what the list shows of the document. */
fun documentScreen(ui: Ui, words: Words, document: RememberedDocument, onBack: () -> Unit): View {
    val name = nameOf(ui, document)
    val photo = document.photo?.let { ui.photo(it, 144, ui.text(R.string.document_photo_of, name)) }
    val content = mutableListOf<View>(ui.title(name))
    if (photo != null) {
        (photo.layoutParams as LinearLayout.LayoutParams).topMargin = ui.dp(Ui.GAP_LARGE)
        content.add(photo)
        content.add(ui.note(ui.text(R.string.document_photo_kept)))
    } else {
        content.add(ui.note(ui.text(R.string.document_no_photo)))
    }
    document.name?.let { content.add(ui.body(it)) }
    content.add(ui.note(ui.text(R.string.document_issued_by, words.country(document.country))))
    content.add(ui.note(ui.text(R.string.document_expires, words.zoneDate(document.expiry))))
    content.add(ui.mono(ui.text(R.string.number_tail, document.numberTail)).apply { contentDescription = ui.text(R.string.document_number_ends, document.numberTail) })
    return ui.screen(name, onBack, content)
}

/** Which remembered document the user is about to read: tapping one chooses it. */
fun documentPickerScreen(ui: Ui, words: Words, documents: List<RememberedDocument>, onPick: (RememberedDocument) -> Unit, onBack: () -> Unit): View {
    val cards = documents.map { document ->
        ui.card(summary(ui, words, document, photo = false)).apply {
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
 * What a document shows of itself: its photo if the user turned that on and it was read, else a plain figure, the
 * nickname, the holder's name if the user turned it on, the country, the expiry date and the end of the number. With
 * [onPhoto] the photo is a button that opens the document's own screen. Only My documents shows the photo ([photo]): the
 * screen that asks which document is about to be read for a request shows the figure.
 */
private fun summary(ui: Ui, words: Words, document: RememberedDocument, onPhoto: (() -> Unit)? = null, photo: Boolean = true): View {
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
    val picture = document.photo?.takeIf { photo }?.let { ui.photo(it, THUMBNAIL_DP, ui.text(R.string.document_photo_of, nameOf(ui, document))) }?.apply {
        if (onPhoto != null) {
            contentDescription = ui.text(R.string.document_photo_open, nameOf(ui, document))
            isFocusable = true
            setOnClickListener { onPhoto() }
        }
    } ?: ui.icon(R.drawable.ic_avatar, R.color.ink_soft, 48).apply {
        // The figure says "no photo" only where a photo could have been: it is nothing but a picture where the photo is not shown.
        if (photo) {
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
            contentDescription = ui.text(R.string.document_no_photo)
        }
    }
    return ui.row(picture, facts, top = 0)
}

/** What came of asking the chip for the photo when a passport is added. */
enum class PhotoRead { NOT_ASKED, READ, FAILED }

/** The photo of a document in the list: 54 dp wide and 72 high (3:4). */
private const val THUMBNAIL_DP = 54
