package org.smartsocialcontracts.passportproof.ui

import android.text.InputType
import android.view.View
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

/** The notices the licences of the libraries require, and their full texts. [files] are the texts that can be opened from here. */
fun licencesScreen(ui: Ui, text: String, files: List<Pair<String, () -> Unit>>, onBack: () -> Unit): View {
    val content = listOf(ui.title(ui.text(R.string.licences_title)), ui.note(text)) + files.flatMap { (name, open) -> listOf(ui.divider(), ui.link(name, onClick = open)) }
    return ui.screen(ui.text(R.string.licences_title), onBack, content)
}
