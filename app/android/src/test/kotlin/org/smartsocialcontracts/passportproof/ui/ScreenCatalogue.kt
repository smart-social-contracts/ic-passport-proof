package org.smartsocialcontracts.passportproof.ui

import android.content.Context
import android.view.View
import android.view.ViewGroup
import android.widget.Switch
import org.smartsocialcontracts.passportproof.BuildDetails
import org.smartsocialcontracts.passportproof.R
import org.smartsocialcontracts.passportproof.core.chip.ChipAccessKey
import org.smartsocialcontracts.passportproof.core.documents.ChipFiles
import org.smartsocialcontracts.passportproof.core.documents.RememberedDocument
import org.smartsocialcontracts.passportproof.core.files.FileException
import org.smartsocialcontracts.passportproof.core.files.FileFailure
import org.smartsocialcontracts.passportproof.core.history.HistoryEntry
import org.smartsocialcontracts.passportproof.core.history.Outcome
import org.smartsocialcontracts.passportproof.core.ic.Principal
import org.smartsocialcontracts.passportproof.core.mrz.MrzException
import org.smartsocialcontracts.passportproof.core.mrz.MrzField
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey
import org.smartsocialcontracts.passportproof.core.mrz.MrzProblem
import org.smartsocialcontracts.passportproof.core.progress.Download
import org.smartsocialcontracts.passportproof.core.progress.ProofStep
import org.smartsocialcontracts.passportproof.core.progress.StepState
import org.smartsocialcontracts.passportproof.core.progress.StepStatus
import org.smartsocialcontracts.passportproof.core.protocol.Blocked
import org.smartsocialcontracts.passportproof.core.protocol.ChipAuth
import org.smartsocialcontracts.passportproof.core.protocol.Consent
import org.smartsocialcontracts.passportproof.core.protocol.Query
import org.smartsocialcontracts.passportproof.core.protocol.RegistryRefusedException
import org.smartsocialcontracts.passportproof.nfc.AntennaSpot
import java.io.File
import java.io.IOException
import java.math.BigInteger

/** One screen of the app in one state, as the tests draw and check it. */
class Shot(val name: String, val landscape: Boolean = false, val build: () -> View)

/**
 * Every screen of the app in the states worth looking at, built the way the activity builds them, with made-up data:
 * the requester, the documents and the times are invented, and "Utopia" is the country of ICAO's specimen documents.
 * `ScreensTest` draws them for docs/ui and checks each for labels, touch sizes and text that fits.
 */
class ScreenCatalogue(private val context: Context) {
    private val ui = Ui(context)
    private val words = Words(context)
    private fun text(id: Int, vararg args: Any) = context.getString(id, *args)

    private val requester = Principal.fromText("rrkah-fqaaa-aaaaa-aaaaq-cai")
    private val registry = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")
    private val expires = 1_795_003_600_000L
    private val label = "Riverside Housing Co-op"

    private fun consent(mask: Int, blocked: Blocked? = null, test: Boolean = false) = Consent(requester, registry, label, Query(mask, 18), expires, blocked, test)

    /** The made-up face of tools/synthetic-passport/faces as the app keeps it: 144 x 185 pixels, a JPEG of 3 KB. */
    private val face = File(requireNotNull(System.getProperty("policy.repoRoot")), "tools/synthetic-passport/faces/face-thumbnail.jpg").readBytes()

    private fun document(
        nickname: String,
        country: String,
        tail: String,
        showName: Boolean,
        name: String?,
        keepChipKey: Boolean,
        chipKey: ChipAccessKey?,
        showPhoto: Boolean = false,
        photo: ByteArray? = null,
        answerWithoutChip: Boolean = false,
        chipFiles: ChipFiles? = null,
    ) = RememberedDocument(
        "0001795000000-0000000a", nickname, country, "350101", tail, showName, name, showPhoto = showPhoto, photo = photo,
        salt = BigInteger.ONE, privateNullifier = BigInteger.TWO, fingerprint = ByteArray(32), keepChipKey = keepChipKey, chipKey = chipKey,
        answerWithoutChip = answerWithoutChip, chipFiles = chipFiles,
    )

    // The three states of the key that opens the chip: kept, to be kept at the next typed read, and not kept.
    private val mine = document("My passport", "UTO", "00A", showName = true, name = "ANNA MARIA ERIKSSON", keepChipKey = true, chipKey = ChipAccessKey(ByteArray(20), null))
    private val second = document("Work passport", "NLD", "X7K", showName = false, name = null, keepChipKey = true, chipKey = null)
    private val unnamed = document("", "UTO", "4B2", showName = true, name = null, keepChipKey = false, chipKey = null)

    /** The documents of the list screen, for the tests that tap their switches. */
    val documentsForTests = listOf(mine, second, unnamed)

    // The photo (R9): off by default, turned on and read, or turned on and still to be read.
    val withoutPhoto get() = second
    val withPhoto = document("My passport", "UTO", "00A", showName = true, name = "ANNA MARIA ERIKSSON", keepChipKey = true, chipKey = ChipAccessKey(ByteArray(20), null), showPhoto = true, photo = face)
    private val photoPending = document("Work passport", "NLD", "X7K", showName = false, name = null, keepChipKey = true, chipKey = null, showPhoto = true)

    // Answering without the chip: off unless the user turns it on; on with the chip's files kept; on and still to be read.
    val answersWithoutChip = document(
        "My passport", "UTO", "00A", showName = false, name = null, keepChipKey = true, chipKey = ChipAccessKey(ByteArray(20), null),
        answerWithoutChip = true, chipFiles = ChipFiles(ByteArray(93), ByteArray(162)),
    )
    private val answersWithoutChipLater = document("Work passport", "NLD", "X7K", showName = false, name = null, keepChipKey = true, chipKey = null, answerWithoutChip = true)
    private val withoutChipActions = WithoutChipActions({}, {}, {}, {})

    private val homeActions = HomeActions({}, {}, {}, {}, {}, {})
    private val mrzActions = MrzActions({}, {}, {}, {}, {}, {}, {})
    private val scanActions = ScanActions({}, {}, {}, {}, {})
    private val noLockActions = DocumentActions(add = null, showName = { _, _ -> }, keepChipKey = { _, _ -> }, answerWithoutChip = { _, _ -> }, showPhoto = { _, _ -> }, readPhoto = {}, open = {}, rename = {}, delete = {}, deleteAll = {}, back = {})
    private val addActions = MrzActions({}, {}, {}, {}, choose = null, cancel = {}, back = {})
    val documentActions = DocumentActions(add = {}, showName = { _, _ -> }, keepChipKey = { _, _ -> }, answerWithoutChip = { _, _ -> }, showPhoto = { _, _ -> }, readPhoto = {}, open = {}, rename = {}, delete = {}, deleteAll = {}, back = {})
    private val detailsTitle = text(R.string.mrz_title)
    private val antenna = AntennaSpot.of(deviceWidthMm = 71, deviceHeightMm = 152, antennaXMm = 36, antennaYMm = 40)

    private val history = listOf(
        HistoryEntry(1_795_000_000_000L, requester.toText(), registry.toText(), label, Query.NATIONALITY or Query.AGE or Query.CHIP_AUTH, 18, Outcome.ACCEPTED, test = false),
        HistoryEntry(1_794_900_000_000L, requester.toText(), registry.toText(), "Night bus pass", 0, 0, Outcome.UNCERTAIN, test = false),
        HistoryEntry(1_794_800_000_000L, "aaaaa-aa", registry.toText(), "Demo desk", Query.NOT_EXPIRED, 0, Outcome.REFUSED, test = true),
    )

    private val technicalDetails = """
        app version: 0.1.0-rc.1
        data group hash: SHA-224 (2.16.840.1.101.3.4.2.4)
        signed attributes hash: SHA-256 (2.16.840.1.101.3.4.2.1)
        document signature: RSASSA-PSS (1.2.840.113549.1.1.10), hash SHA-256 (2.16.840.1.101.3.4.2.1), mask hash SHA-256 (2.16.840.1.101.3.4.2.1), salt 32 bytes
        document signer key: RSA (1.2.840.113549.1.1.1), 2048 bits, exponent 65537
        certificate signature: RSA with SHA-256 (1.2.840.113549.1.1.11)
        chip key: none
    """.trimIndent()

    private val buildDetails = BuildDetails(
        version = "0.1.0-rc.1", buildNumber = 2, commit = "b9273a3f0c5e1d7a4b8862f95d13c7ae604f21bd", changed = true, committedAt = 1_796_128_373, builtAt = 1_797_156_120,
        debug = true, registries = listOf(registry.toText()), signer = "3f7a".repeat(16),
    )

    private fun step(step: ProofStep, status: StepStatus, elapsed: Long = 0, estimate: Long? = null, download: Download? = null) = StepState(step, status, elapsed, estimate, download)

    // A passport that is new to this phone: its circuits, and the others that come with them, are fetched first.
    private val downloading = listOf(
        step(ProofStep.PREPARE, StepStatus.DONE, 2_400),
        step(ProofStep.DOWNLOAD, StepStatus.RUNNING, 4_000, download = Download(6_291_456, 21_812_000)),
        step(ProofStep.PROVE_CERTIFICATE, StepStatus.WAITING, 0, 12_000),
        step(ProofStep.PROVE_SIGNATURE, StepStatus.WAITING, 0, 14_000),
        step(ProofStep.PROVE_DATA, StepStatus.WAITING, 0, 12_000),
        step(ProofStep.REGISTER, StepStatus.WAITING),
        step(ProofStep.PROVE_REQUEST, StepStatus.WAITING, 0, 9_000),
        step(ProofStep.SEND, StepStatus.WAITING),
    )

    private val filesNotServed = FileException(FileFailure.NOT_SERVED, "The registry answered 404 for reg_dg_sha256.json")
    private val filesActions = FilesActions(downloadAll = {}, delete = {}, back = {})

    private val registering = listOf(
        step(ProofStep.PREPARE, StepStatus.DONE, 3_200),
        step(ProofStep.PROVE_CERTIFICATE, StepStatus.DONE, 14_100, 12_000),
        step(ProofStep.PROVE_SIGNATURE, StepStatus.RUNNING, 6_000, 14_000),
        step(ProofStep.PROVE_DATA, StepStatus.WAITING, 0, 12_000),
        step(ProofStep.REGISTER, StepStatus.WAITING),
        step(ProofStep.PROVE_REQUEST, StepStatus.WAITING, 0, 75_000),
        step(ProofStep.SEND, StepStatus.WAITING),
    )

    private val answering = listOf(
        step(ProofStep.PREPARE, StepStatus.DONE, 2_100),
        step(ProofStep.PROVE_REQUEST, StepStatus.DONE, 9_300, 10_000),
        step(ProofStep.SEND, StepStatus.RUNNING, 1_000),
    )

    private fun camera(frame: (Float, Float) -> android.graphics.RectF, picture: Int, hint: Int, byHand: Int) =
        cameraScreen(ui, View(context).apply { setBackgroundColor(0xFF6E6E6E.toInt()) }, frame, text(picture), text(hint), text(byHand), {}, {}).view

    private fun proving(steps: List<StepState>) = ProvingScreen(ui, words).apply { show(steps) }.view

    private fun prove(known: String? = null, notChosen: String? = null, canRemember: Boolean = true, locked: Boolean = false) =
        proveScreen(ui, text(R.string.prove_chip_done), known, notChosen, canRemember, ProveActions({}, if (locked) { {} } else null, {}, {}))

    /** The first switch of a screen turned on, as when the user taps "Remember this document". */
    private fun View.withFirstSwitchOn(): View = apply { switches(this).first().isChecked = true }

    private fun switches(view: View): List<Switch> = when (view) {
        is Switch -> listOf(view)
        is ViewGroup -> (0 until view.childCount).flatMap { switches(view.getChildAt(it)) }
        else -> emptyList()
    }

    val shots: List<Shot> = listOf(
        Shot("home") { homeScreen(ui, "", null, null, documents = 2, historyOn = true, version = "0.1.0-rc.1", actions = homeActions) },
        Shot("home-first-time") { homeScreen(ui, "", null, null, documents = 0, historyOn = false, version = "0.1.0-rc.1", actions = homeActions) },
        Shot("home-not-a-link") { homeScreen(ui, "https://example.org", Failure(text(R.string.home_not_a_link)), null, 0, false, "0.1.0-rc.1", homeActions) },
        Shot("home-refused") { homeScreen(ui, "", Failure(text(R.string.error_rejected), "Rejected (5): canister ryjl3-tyaaa-aaaaa-aaaba-cai is stopped"), null, 0, false, "0.1.0-rc.1", homeActions) },
        Shot("home-declined") { homeScreen(ui, "", null, text(R.string.home_declined), 0, false, "0.1.0-rc.1", homeActions) },
        Shot("request-loading") { fetchingScreen(ui) {} },
        Shot("consent") { consentScreen(ui, words, consent(Query.NATIONALITY or Query.AGE), {}, {}, {}) },
        Shot("consent-chip-needed-test-registry") { consentScreen(ui, words, consent(Query.AGE or Query.NOT_EXPIRED or Query.CHIP_AUTH, test = true), {}, {}, {}) },
        Shot("consent-nothing-asked-expired") { consentScreen(ui, words, consent(0, Blocked.EXPIRED), {}, {}, {}) },
        Shot("passport-details") { mrzScreen(ui, detailsTitle, zoneMode = false, problem = null, fromCamera = null, chosen = null, mayFillKey = false, photo = null, actions = mrzActions).view },
        Shot("passport-details-from-camera") { mrzScreen(ui, detailsTitle, false, null, MrzKey.fromFields("X0000000A", "900101", "350101"), null, false, null, mrzActions).view },
        Shot("passport-details-problem") { mrzScreen(ui, detailsTitle, false, words.of(MrzException(MrzProblem.CHECK_DIGIT, MrzField.BIRTH_DATE)), null, null, false, null, mrzActions).view },
        Shot("passport-details-chosen-document") { mrzScreen(ui, detailsTitle, false, null, null, second, false, null, mrzActions).view },
        Shot("passport-details-zone") { mrzScreen(ui, detailsTitle, zoneMode = true, problem = words.of(MrzException(MrzProblem.ZONE_SHAPE)), fromCamera = null, chosen = null, mayFillKey = false, photo = null, actions = mrzActions).view },
        Shot("camera-zone", landscape = true) { camera(FrameGuideView.ZONE, R.string.camera_zone_picture, R.string.camera_zone_hint, R.string.camera_type_instead) },
        Shot("camera-request-code", landscape = true) { camera(FrameGuideView.CODE, R.string.qr_picture, R.string.qr_hint, R.string.qr_paste_instead) },
        Shot("chip-waiting") { scanScreen(ui, ScanState.Listening, antenna = null, savedFor = null, actions = scanActions).view },
        Shot("chip-waiting-antenna-known") { scanScreen(ui, ScanState.Listening, antenna, null, scanActions).apply { status!!.text = text(R.string.scan_reading_security) }.view },
        Shot("chip-failed-moved") { scanScreen(ui, ScanState.Failed(text(R.string.scan_lost), wrongDetails = false), antenna, null, scanActions).view },
        Shot("chip-failed-wrong-details") { scanScreen(ui, ScanState.Failed(text(R.string.scan_denied), wrongDetails = true), null, null, scanActions).view },
        Shot("chip-nfc-off") { scanScreen(ui, ScanState.NfcOff, null, null, scanActions).view },
        Shot("chip-no-nfc") { scanScreen(ui, ScanState.NoNfc, null, null, scanActions).view },
        Shot("prove") { prove() },
        Shot("prove-remember") { prove().withFirstSwitchOn() },
        Shot("prove-known-document") { prove(known = "My passport") },
        Shot("prove-other-document-locked") { prove(notChosen = "Work passport", locked = true) },
        Shot("prove-no-screen-lock") { prove(canRemember = false) },
        Shot("proving-new-document") { proving(registering) },
        Shot("proving-known-document") { proving(answering) },
        Shot("failure-network") { failureScreen(ui, words.of(IOException()), maybeSent = true, onRetry = {}, onHome = {}, onBack = {}) },
        Shot("failure-registry-refused") { failureScreen(ui, Failure(text(R.string.error_refused), "request already answered"), false, {}, {}, {}) },
        Shot("unsupported-document") {
            unsupportedScreen(ui, "This document uses the hash SHA-224, which this version of the app cannot prove yet.", technicalDetails, {}, {}, {})
        },
        Shot("done") {
            val sees = listOf(text(R.string.result_once), text(R.string.result_nationality, "UTO"), text(R.string.result_age, 18))
            doneScreen(ui, label, test = false, sees = sees, chipSays = words.of(ChipAuth.AA_FRESH), identifier = "3fa9c1d27be04a61", inHistory = true, returnTo = null, onHome = {})
        },
        Shot("done-test-registry-no-chip-key") {
            val sees = listOf(text(R.string.result_once), text(R.string.result_not_expired))
            doneScreen(ui, "Demo desk", true, sees, words.of(ChipAuth.NONE_UNSUPPORTED), "9b10e4aa07c35d2f", false, null) {}
        },
        Shot("done-with-return-link") {
            doneScreen(ui, label, false, listOf(text(R.string.result_once)), words.of(ChipAuth.AA_SKIPPED), "3fa9c1d27be04a61", false, returnTo = ReturnTo("members.riverside-housing.example") {}, onHome = {})
        },
        Shot("history") { historyScreen(ui, words, on = true, entries = history, actions = HistoryActions({}, {}, {}, {})) },
        Shot("history-off") { historyScreen(ui, words, on = false, entries = emptyList(), actions = HistoryActions({}, {}, {}, {})) },
        Shot("documents") { documentsScreen(ui, words, documentsForTests, usable = true, kept = 3, remark = null, actions = documentActions) },
        Shot("documents-none") { documentsScreen(ui, words, emptyList(), usable = true, kept = 0, remark = null, actions = documentActions) },
        Shot("documents-none-no-screen-lock") { documentsScreen(ui, words, emptyList(), usable = false, kept = 0, remark = null, actions = noLockActions) },
        Shot("documents-unreadable-no-screen-lock") { documentsScreen(ui, words, emptyList(), usable = false, kept = 2, remark = null, actions = noLockActions) },
        Shot("documents-add-details") { mrzScreen(ui, text(R.string.documents_add), zoneMode = false, problem = null, fromCamera = null, chosen = null, mayFillKey = false, photo = false, actions = addActions).view },
        Shot("documents-add") { addDocumentScreen(ui, known = null, photo = PhotoRead.NOT_ASKED, problem = null, onAdd = {}, onCancel = {}) },
        Shot("documents-add-already-there") { addDocumentScreen(ui, known = "My passport", photo = PhotoRead.NOT_ASKED, problem = null, onAdd = {}, onCancel = {}) },
        Shot("documents-choose") { documentPickerScreen(ui, words, listOf(mine, second), {}, {}) },
        Shot("documents-rename") { renameScreen(ui, mine, {}, {}) },
        Shot("chip-waiting-saved-details") { scanScreen(ui, ScanState.Listening, antenna, "My passport", scanActions).view },
        Shot("passport-details-saved-code-refused") { mrzScreen(ui, detailsTitle, false, text(R.string.mrz_saved_refused), null, mine, false, null, mrzActions).view },
        Shot("failure-passport-already-answered") {
            failureScreen(ui, words.of(RegistryRefusedException("this document has already answered a request in this scope (nullifier used)")), false, {}, {}, {})
        },
        Shot("passport-details-remembered-documents") { mrzScreen(ui, detailsTitle, false, null, null, null, true, null, mrzActions).view },
        // The photo (R9): off by default, asked for when a passport is added or turned on in the list, kept small, shown only here.
        Shot("documents-with-photo") { documentsScreen(ui, words, listOf(withPhoto, photoPending, second), usable = true, kept = 3, remark = null, actions = documentActions) },
        Shot("documents-photo-not-shown") { documentsScreen(ui, words, listOf(photoPending), usable = true, kept = 1, remark = text(R.string.documents_photo_not_shown), actions = documentActions) },
        Shot("document-photo") { documentScreen(ui, words, withPhoto, {}) },
        Shot("documents-add-details-photo-on") { mrzScreen(ui, text(R.string.documents_add), zoneMode = false, problem = null, fromCamera = null, chosen = null, mayFillKey = false, photo = true, actions = addActions).view },
        Shot("documents-add-photo-read") { addDocumentScreen(ui, known = null, photo = PhotoRead.READ, problem = null, onAdd = {}, onCancel = {}) },
        Shot("documents-add-photo-failed") { addDocumentScreen(ui, known = null, photo = PhotoRead.FAILED, problem = null, onAdd = {}, onCancel = {}) },
        Shot("passport-details-photo-document") { mrzScreen(ui, text(R.string.photo_title), false, null, null, photoPending, false, null, mrzActions).view },
        Shot("chip-reading-photo") { scanScreen(ui, ScanState.Listening, antenna = null, savedFor = null, actions = scanActions).apply { status!!.text = text(R.string.scan_reading_photo) }.view },
        Shot("licences") {
            licencesScreen(
                ui, "ic-passport-proof is free software under the Apache License 2.0.\n\nIt contains JMRTD and SCUBA (LGPL), BouncyCastle (MIT), Tesseract and Leptonica, and ZXing (Apache 2.0).",
                listOf("Apache 2.0" to {}, "LGPL 3.0" to {}), version = buildDetails.shortVersion to {}, proofFiles = text(R.string.files_count, 13, 48) to {}, onBack = {},
            )
        },
        // The proof files: the compiled circuits are not in the APK. They are fetched when a passport first needs them, or all at once.
        Shot("proving-downloading-files") { proving(downloading) },
        Shot("failure-files-not-served") { failureScreen(ui, words.of(filesNotServed), maybeSent = false, onRetry = {}, onHome = {}, onBack = {}) },
        Shot("proof-files") { filesScreen(ui, FilesState(13, 48, words.megabytes(21_812_000), words.megabytes(114_400_000)), null, filesActions) },
        Shot("proof-files-none-no-registry") { filesScreen(ui, FilesState(0, 48, words.megabytes(0), words.megabytes(114_400_000)), null, FilesActions(downloadAll = null, delete = {}, back = {})) },
        Shot("proof-files-download-failed") { filesScreen(ui, FilesState(5, 48, words.megabytes(7_300_000), words.megabytes(114_400_000)), words.of(filesNotServed), filesActions) },
        Shot("proof-files-downloading") { downloadScreen(ui) {}.apply { status.text = text(R.string.files_downloading, words.megabytes(34_600_000), words.megabytes(114_400_000)) }.view },
        // Answering without the chip: opt-in per document, and said before the proof is made.
        Shot("documents-answer-without-chip") { documentsScreen(ui, words, listOf(answersWithoutChip, answersWithoutChipLater), usable = true, kept = 2, remark = null, actions = documentActions) },
        Shot("without-chip") { withoutChipScreen(ui, "My passport", label, hasChipKey = true, mustReadChip = null, actions = withoutChipActions) },
        Shot("without-chip-no-chip-key") { withoutChipScreen(ui, "My passport", label, hasChipKey = false, mustReadChip = null, actions = withoutChipActions) },
        Shot("without-chip-not-registered") { withoutChipScreen(ui, "My passport", label, hasChipKey = true, mustReadChip = text(R.string.flow_registering_needs_chip), actions = withoutChipActions) },
        Shot("version") { versionScreen(ui, buildDetails.rows(::text), onCopy = {}, onBack = {}) },
    )
}
