package org.smartsocialcontracts.passportproof.ui

import android.text.InputType
import android.view.View
import android.widget.TextView
import org.smartsocialcontracts.passportproof.R
import org.smartsocialcontracts.passportproof.core.protocol.Consent

/** What the home screen leads to. */
class HomeActions(
    val scan: () -> Unit,
    /** The link the user typed or pasted. */
    val open: (String) -> Unit,
    val documents: () -> Unit,
    /** Read a passport to add it to My documents, without a request. */
    val addDocument: () -> Unit,
    val history: () -> Unit,
    val about: () -> Unit,
)

/**
 * Where the app starts: scan or paste a request, and the ways to what the phone keeps. [problem] is something that
 * went wrong, with the layer below's own words if it had any; [remark] something that just happened.
 */
fun homeScreen(ui: Ui, typed: String, problem: Failure?, remark: String?, documents: Int, historyOn: Boolean, version: String, actions: HomeActions): View {
    val link = ui.field(ui.text(R.string.home_link), ui.text(R.string.link_example), InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI, lines = 2)
    link.input.setText(typed)
    val content = listOfNotNull(
        ui.section(ui.text(R.string.app_name)),
        ui.title(ui.text(R.string.home_headline)),
        ui.lead(ui.text(R.string.home_lead)),
        problem?.let { ui.alert(it.text) },
        problem?.detail?.let(ui::mono),
        remark?.let(ui::remark),
        with(ui) { primaryButton(text(R.string.home_scan), actions.scan).gap(Ui.GAP_SECTION) },
        link.view,
        ui.note(ui.text(R.string.home_link_help)),
        ui.secondaryButton(ui.text(R.string.continue_)) { actions.open(link.input.text.toString()) },
        ui.divider(top = Ui.GAP_SECTION),
        ui.link(ui.text(R.string.home_documents), if (documents > 0) documents.toString() else "", actions.documents),
        ui.divider(),
        // With nothing in the list yet, the way to put the first passport into it is on the home screen too.
        if (documents == 0) ui.link(ui.text(R.string.documents_add), onClick = actions.addDocument) else null,
        if (documents == 0) ui.divider() else null,
        ui.link(ui.text(R.string.home_history), ui.text(if (historyOn) R.string.on else R.string.off), actions.history),
        ui.divider(),
        ui.link(ui.text(R.string.home_about), onClick = actions.about),
        ui.divider(),
        with(ui) { note(text(R.string.home_privacy)).gap(Ui.GAP_SECTION) },
        ui.note(ui.text(R.string.home_version, version)),
    )
    return ui.screen(ui.text(R.string.app_name), onBack = null, content = content)
}

/** Waiting for the registry's answer about a request. */
fun fetchingScreen(ui: Ui, onBack: () -> Unit): View =
    ui.screen(ui.text(R.string.fetch_title), onBack, listOf(ui.title(ui.text(R.string.fetch_title)), ui.busy(ui.text(R.string.fetch_status)).first))

/**
 * What a service asks, in plain words, before anything is read or sent (R6): who asks, what, what the chip check means
 * for this request, what is always and never shared, and until when the request is valid.
 */
fun consentScreen(ui: Ui, words: Words, consent: Consent, onApprove: () -> Unit, onDecline: () -> Unit, onBack: () -> Unit): View {
    val who = ui.card(
        ui.caption(ui.text(R.string.consent_label)),
        with(ui) { body("“${consent.scope}”").gap(Ui.GAP_TINY) },
        ui.note(ui.text(R.string.consent_label_note)),
        ui.caption(ui.text(R.string.requester)),
        ui.mono(consent.requester.toText()),
        ui.caption(ui.text(R.string.service_canister)),
        ui.mono(consent.registry.toText()),
    )
    val content = listOfNotNull(
        if (consent.testRegistry) ui.banner(ui.text(R.string.test_registry)) else null,
        ui.title(ui.text(R.string.consent_title)),
        ui.section(ui.text(R.string.consent_who)),
        who,
        ui.section(ui.text(R.string.consent_what)),
    ) + words.asks(consent.query).map(ui::fact) + listOfNotNull(
        ui.section(ui.text(R.string.consent_chip)),
        ui.body(ui.text(if (consent.query.requiresChipAuth) R.string.consent_chip_required else R.string.consent_chip_optional)),
        ui.section(ui.text(R.string.consent_always)),
        ui.body(ui.text(R.string.consent_always_text)),
        ui.note(ui.text(R.string.consent_never)),
        ui.section(ui.text(R.string.consent_valid_until)),
        ui.body(words.time(consent.expiresAtMs)),
        consent.blocked?.let { ui.alert(words.of(it)) },
    )
    val actions = if (consent.blocked != null) {
        listOf(ui.secondaryButton(ui.text(R.string.back), onBack))
    } else {
        listOf(ui.primaryButton(ui.text(R.string.consent_approve), onApprove), ui.textButton(ui.text(R.string.consent_decline), onDecline))
    }
    return ui.screen(ui.text(R.string.consent_title), onBack, content, actions)
}

/**
 * About the app: the way to the build's details, with its [version], and to the proof files, with how many of them are on
 * the phone ([proofFiles]; both null on a licence's own page), then the notices the licences of the libraries require.
 * [files] are the full texts that can be opened from here.
 */
fun licencesScreen(
    ui: Ui, text: String, files: List<Pair<String, () -> Unit>>, version: Pair<String, () -> Unit>?, proofFiles: Pair<String, () -> Unit>?, onBack: () -> Unit,
): View {
    val content = listOfNotNull(
        ui.title(ui.text(R.string.licences_title)),
        version?.let { (name, open) -> ui.link(ui.text(R.string.version_title), name, open) },
        version?.let { ui.divider() },
        proofFiles?.let { (have, open) -> ui.link(ui.text(R.string.files_title), have, open) },
        proofFiles?.let { ui.divider() },
        ui.note(text),
    ) + files.flatMap { (name, open) -> listOf(ui.divider(), ui.link(name, onClick = open)) }
    return ui.screen(ui.text(R.string.licences_title), onBack, content)
}

/** Which build of the app this is: [rows] are names and values, and [onCopy] copies exactly what is shown. */
fun versionScreen(ui: Ui, rows: List<Pair<String, String>>, onCopy: () -> Unit, onBack: () -> Unit): View {
    val copied = ui.note("").apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
    val content = listOf(ui.title(ui.text(R.string.version_title))) + rows.flatMap { (name, value) -> listOf(ui.caption(name), ui.mono(value)) } + copied
    val copy = ui.primaryButton(ui.text(R.string.version_copy)) {
        onCopy()
        copied.text = ui.text(R.string.unsupported_copied)
    }
    return ui.screen(ui.text(R.string.version_title), onBack, content, listOf(copy))
}

/** What the phone holds of the proof files: how many of how many, and the megabytes they take and all of them would take. */
class FilesState(val have: Int, val of: Int, val megabytes: String, val allMegabytes: String)

class FilesActions(
    /** Null when this build knows no registry to fetch them from. */
    val downloadAll: (() -> Unit)?,
    val delete: () -> Unit,
    val back: () -> Unit,
)

/**
 * The proof files: the compiled circuits, which the app fetches from the registry. What they are, how many are on the
 * phone, what a download can tell a watcher (docs/THREAT_MODEL.md, T16) and the two things to do about it: fetch all of
 * them now, or delete what is there. [problem] is why the last download stopped.
 */
fun filesScreen(ui: Ui, state: FilesState, problem: Failure?, actions: FilesActions): View {
    val content = listOfNotNull(
        ui.title(ui.text(R.string.files_title)),
        ui.lead(ui.text(R.string.files_lead)),
        problem?.let { ui.alert(it.text) },
        problem?.detail?.let(ui::mono),
        ui.body(ui.text(R.string.files_have, state.have, state.of, state.megabytes)),
        if (actions.downloadAll == null) ui.alert(ui.text(R.string.files_no_registry)) else null,
        ui.section(ui.text(R.string.files_tells_title)),
        ui.body(ui.text(R.string.files_tells)),
    )
    val buttons = listOfNotNull(
        actions.downloadAll?.takeIf { state.have < state.of }?.let { ui.primaryButton(ui.text(R.string.files_download_all, state.allMegabytes), it) },
        if (state.have > 0) ui.secondaryButton(ui.text(R.string.files_delete), actions.delete) else null,
    )
    return ui.screen(ui.text(R.string.files_title), actions.back, content, buttons)
}

/** [status] says how far the download is. */
class DownloadScreen(val view: View, val status: TextView)

/** Every proof file is being fetched: how far it is, and the way to stop it. */
fun downloadScreen(ui: Ui, onStop: () -> Unit): DownloadScreen {
    val (line, status) = ui.busy(ui.text(R.string.files_starting))
    // The megabytes change a hundred times: a screen reader would read every one of them out.
    status.accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_NONE
    val content = listOf(ui.title(ui.text(R.string.files_title)), line, ui.note(ui.text(R.string.files_downloading_note)))
    return DownloadScreen(ui.screen(ui.text(R.string.files_title), onStop, content, listOf(ui.secondaryButton(ui.text(R.string.files_stop), onStop))), status)
}
