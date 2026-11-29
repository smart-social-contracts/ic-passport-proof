package org.smartsocialcontracts.passportproof

import android.app.Activity
import android.content.Intent
import android.provider.Settings
import android.widget.TextView
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.WindowManager
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipChecks
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.chip.ChipEvent
import org.smartsocialcontracts.passportproof.core.chip.ChipException
import org.smartsocialcontracts.passportproof.core.chip.ChipFailure
import org.smartsocialcontracts.passportproof.core.chip.ReadStep
import org.smartsocialcontracts.passportproof.core.ic.CertificateException
import org.smartsocialcontracts.passportproof.core.ic.CertificateVerifier
import org.smartsocialcontracts.passportproof.core.ic.IcAgent
import org.smartsocialcontracts.passportproof.core.ic.IcHttpTransport
import org.smartsocialcontracts.passportproof.core.ic.IcProtocolException
import org.smartsocialcontracts.passportproof.core.ic.IcRejectedException
import org.smartsocialcontracts.passportproof.core.ic.CandidException
import org.smartsocialcontracts.passportproof.core.mrz.MrzException
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey
import org.smartsocialcontracts.passportproof.core.mrz.MrzParser
import org.smartsocialcontracts.passportproof.core.protocol.Consent
import org.smartsocialcontracts.passportproof.core.protocol.RegistryClient
import org.smartsocialcontracts.passportproof.core.protocol.RequestException
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import org.smartsocialcontracts.passportproof.core.protocol.RequestRef
import org.smartsocialcontracts.passportproof.nfc.NfcScan
import org.smartsocialcontracts.passportproof.nfc.NfcState
import org.smartsocialcontracts.passportproof.ui.Ui
import java.io.IOException
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.Executors

/** One activity, one screen at a time. State lives in memory only: nothing about the passport is stored (R1). */
class MainActivity : Activity() {
    private val ui by lazy { Ui(this) }
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var config: AppConfig
    private val scan by lazy { NfcScan(this, worker) }
    private var scanning = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // R1: no screenshots or recents thumbnails of screens that can show passport data.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        open(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        open(intent)
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    /** A link opened by the system starts the request at once; a plain launch shows the home screen. */
    private fun open(intent: Intent?) {
        config = AppConfig.from(applicationInfo, intent)
        val ref = intent?.data?.toString()?.let(RequestRef::parse)
        if (ref != null) fetch(ref) else showHome()
    }

    /** What the back button does on the screen being shown; null leaves the app. */
    private var onBack: (() -> Unit)? = null

    private fun show(view: View, back: (() -> Unit)? = null) {
        stopScan()
        onBack = back
        setContentView(view)
    }

    private fun stopScan() {
        if (scanning) scan.stop()
        scanning = false
    }

    override fun onPause() {
        stopScan()
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        resumeScan?.invoke()
    }

    private fun showHome(message: String? = null, typed: String = "") {
        val field = ui.input("ipp://request?c=…&r=…", InputType.TYPE_TEXT_VARIATION_URI, lines = 3).apply { setText(typed) }
        val children = mutableListOf<View>(
            ui.title(getString(R.string.app_name)),
            ui.body("Prove a fact from your passport to a service on the Internet Computer, without sharing your passport data."),
            ui.heading("Request link"),
            ui.body("Open a request link, or paste it here."),
            field,
        )
        if (message != null) children.add(ui.error(message))
        children.add(
            ui.button("Continue") {
                val text = field.text.toString()
                val ref = RequestRef.parse(text)
                if (ref == null) showHome("This is not a request link. It looks like ipp://request?c=<canister id>&r=<number>.", text) else fetch(ref)
            },
        )
        children.add(ui.note("Nothing you enter or read from your passport leaves this phone, except the proof you approve. There are no accounts and no analytics."))
        children.add(ui.button("About and licences") { showLicences() })
        show(ui.screen(*children.toTypedArray()))
    }

    /** The notices the licences of JMRTD and SCUBA (LGPL) and the others require, and their full texts. */
    private fun showLicences(file: String = "THIRD_PARTY_LICENSES.md") {
        val text = assets.open("licenses/$file").bufferedReader().use { it.readText() }
        val children = mutableListOf<View>(ui.title("About and licences"), ui.body(text))
        if (file == "THIRD_PARTY_LICENSES.md") {
            listOf("Apache-2.0.txt", "LGPL-3.0.txt", "GPL-3.0.txt", "LGPL-2.1.txt").forEach { name ->
                children.add(ui.button(name.removeSuffix(".txt").replace('-', ' ')) { showLicences(name) })
            }
        }
        children.add(ui.button("Back") { if (file == "THIRD_PARTY_LICENSES.md") showHome() else showLicences() })
        show(ui.screen(*children.toTypedArray()), back = { if (file == "THIRD_PARTY_LICENSES.md") showHome() else showLicences() })
    }

    private fun fetch(ref: RequestRef) {
        show(ui.screen(ui.title("Request"), ui.spinner("Asking the Internet Computer. The answer is checked against the network's root key.")), back = ::showHome)
        worker.execute {
            val result = try {
                val agent = IcAgent(config.baseUrl, IcHttpTransport(config.allowLocal), CertificateVerifier(config.rootKey))
                Result.success(RegistryClient(agent, ref.canister).requestInfo(ref.requestId))
            } catch (e: Exception) {
                Result.failure(e)
            }
            runOnUiThread {
                if (isDestroyed) return@runOnUiThread
                result.fold(
                    onSuccess = { info -> if (info == null) showHome("The registry has no request with this number.") else showConsent(info) },
                    onFailure = { showHome(describe(it)) },
                )
            }
        }
    }

    private fun showConsent(info: RequestInfo) {
        val consent = Consent.of(info, System.currentTimeMillis())
        val children = mutableListOf<View>(
            ui.title("A service asks for a proof"),
            ui.heading("Who asks"),
            ui.body("Requester"),
            ui.identifier(consent.requester.toText()),
            ui.body("Service canister"),
            ui.identifier(consent.registry.toText()),
            ui.note("The requester chose this label: “${consent.scope}”"),
            ui.heading("What it asks"),
        )
        if (consent.asks.isEmpty()) children.add(ui.body("Nothing about you. Only that this passport counts once for the requester."))
        consent.asks.forEach { children.add(ui.body("• $it")) }
        children.add(ui.heading("What is always shared"))
        children.add(ui.body(consent.alwaysShared))
        children.add(ui.note(consent.neverShared))
        children.add(ui.heading("Valid until"))
        children.add(ui.body(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(consent.expiresAtMs))))
        val blocked = consent.blockedReason
        if (blocked != null) {
            children.add(ui.error(blocked))
            children.add(ui.button("Back") { showHome() })
        } else {
            children.add(ui.button("Approve") { showMrz(info) })
            children.add(ui.button("Decline") { showHome("You declined. Nothing was sent.") })
        }
        show(ui.screen(*children.toTypedArray()), back = ::showHome)
    }

    /** The document's number and dates, typed by hand. OCR will fill the same [MrzKey] later. */
    private fun showMrz(info: RequestInfo, zoneMode: Boolean = false, message: String? = null) {
        val children = mutableListOf<View>(
            ui.title("Your passport"),
            ui.body("These details open the chip. They stay on this phone and are not stored."),
        )
        val build: () -> MrzKey
        if (zoneMode) {
            val zone = ui.input("Zone lines, two or three lines", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS, lines = 4)
            children.add(ui.heading("Machine readable zone"))
            children.add(ui.body("Type the lines at the bottom of the photo page. The check digits in them are verified."))
            children.add(zone)
            build = { MrzParser.parse(zone.text.toString().lines()) }
        } else {
            val number = ui.input("Document number", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS)
            val numberCheck = ui.input("Check digit (optional)", InputType.TYPE_CLASS_NUMBER)
            val birth = ui.input("Date of birth, YYMMDD", InputType.TYPE_CLASS_NUMBER)
            val birthCheck = ui.input("Check digit (optional)", InputType.TYPE_CLASS_NUMBER)
            val expiry = ui.input("Date of expiry, YYMMDD", InputType.TYPE_CLASS_NUMBER)
            val expiryCheck = ui.input("Check digit (optional)", InputType.TYPE_CLASS_NUMBER)
            val can = ui.input("CAN (ID cards only, 6 digits)", InputType.TYPE_CLASS_NUMBER)
            children.add(ui.heading("Document number"))
            children.add(ui.row(number, numberCheck))
            children.add(ui.heading("Date of birth"))
            children.add(ui.row(birth, birthCheck))
            children.add(ui.heading("Date of expiry"))
            children.add(ui.row(expiry, expiryCheck))
            children.add(ui.note("The optional check digit is the digit printed right after each field in the zone. Typing it catches typing mistakes."))
            children.add(ui.heading("Card access number"))
            children.add(can)
            build = {
                MrzKey.fromFields(
                    number.text.toString(), birth.text.toString(), expiry.text.toString(),
                    numberCheck.text.toString(), birthCheck.text.toString(), expiryCheck.text.toString(), can.text.toString(),
                )
            }
        }
        if (message != null) children.add(ui.error(message))
        children.add(
            ui.button("Continue") {
                try {
                    val key = build()
                    showScan(info, key)
                } catch (e: MrzException) {
                    showMrz(info, zoneMode, e.message)
                }
            },
        )
        children.add(ui.button(if (zoneMode) "Enter the fields instead" else "Type the zone lines instead") { showMrz(info, !zoneMode) })
        children.add(ui.button("Cancel") { showHome() })
        show(ui.screen(*children.toTypedArray()), back = { showConsent(info) })
    }

    /** Set while the scan screen is up, so that coming back to the app starts listening again. */
    private var resumeScan: (() -> Unit)? = null

    /** Waits for the document, reads the chip, and goes on only if what it gave hangs together. */
    private fun showScan(info: RequestInfo, key: MrzKey, message: String? = null, status: String? = null) {
        resumeScan = null
        val state = scan.state()
        val statusView = ui.body(status ?: "Waiting for the document…")
        val children = mutableListOf<View>(
            ui.title("Read the chip"),
            ui.body("Hold the document against the back of your phone, with the page that has your photo touching it. Keep still until the next screen appears. This can take up to half a minute."),
            ui.note("If nothing happens, move the document slowly along the back of the phone: the NFC antenna sits in a different place on every phone. Thick or metal covers can block the signal."),
        )
        if (message != null) children.add(ui.error(message))
        when (state) {
            NfcState.ABSENT -> children.add(ui.error("This phone has no NFC, so it cannot read a passport."))
            NfcState.DISABLED -> {
                children.add(ui.error("NFC is switched off."))
                children.add(ui.button("Open NFC settings") { startActivity(Intent(Settings.ACTION_NFC_SETTINGS)) })
            }
            NfcState.READY -> {
                children.add(ui.spinner(""))
                children.add(statusView)
            }
        }
        children.add(ui.button("Change the document details") { showMrz(info) })
        children.add(ui.button("Cancel") { showHome() })
        show(ui.screen(*children.toTypedArray()), back = { showMrz(info) })
        if (state != NfcState.READY) return

        val start = {
            scanning = true
            scan.start(key, info.aaChallenge, object : NfcScan.Listener {
                override fun onEvent(event: ChipEvent) {
                    runOnUiThread { (statusView as TextView).text = describe(event) }
                }

                override fun onResult(result: Result<ChipData>) {
                    runOnUiThread { if (!isDestroyed) onChipResult(info, key, result) }
                }
            })
        }
        resumeScan = { if (!scanning) start() }
        start()
    }

    private fun describe(event: ChipEvent): String = when (event) {
        is ChipEvent.Retrying -> "The connection was lost. Hold the document still (try ${event.attempt + 1} of ${event.maxAttempts})."
        is ChipEvent.Step -> when (event.step) {
            ReadStep.CONNECTING -> "Document found. Hold still."
            ReadStep.UNLOCKING -> "Unlocking the chip…"
            ReadStep.READING_COM -> "Reading the chip's file list…"
            ReadStep.READING_SOD -> "Reading the chip's security file…"
            ReadStep.READING_DG1 -> "Reading the document data…"
            ReadStep.READING_DG15 -> "Reading the chip's authentication key…"
            ReadStep.ACTIVE_AUTHENTICATION -> "Asking the chip to prove it is genuine…"
            ReadStep.DONE -> "Done."
        }
    }

    private fun onChipResult(info: RequestInfo, key: MrzKey, result: Result<ChipData>) {
        result.fold(
            onSuccess = { data ->
                val problems = ChipChecks.problems(data)
                if (problems.isNotEmpty()) showScan(info, key, problems.joinToString(" ") + " Try again.")
                else showChipRead(info, data)
            },
            onFailure = { e ->
                val failure = (e as? ChipException)?.failure
                val text = when (failure) {
                    ChipFailure.ACCESS_DENIED -> "The chip did not accept the document details. Check the number and the dates, then try again."
                    ChipFailure.UNSUPPORTED -> e.message ?: "This document is not supported."
                    ChipFailure.CONNECTION_LOST, ChipFailure.TIMEOUT -> "The connection to the chip kept breaking. Hold the document still against the phone and try again."
                    else -> "Reading the chip failed. Try again."
                }
                showScan(info, key, text)
            },
        )
    }

    /** Placeholder until proving is added: shows what was read, without any of its content. */
    private fun showChipRead(info: RequestInfo, data: ChipData) {
        val aa = when (val outcome = data.activeAuth) {
            is ActiveAuthOutcome.Done -> "The chip answered the authentication challenge."
            is ActiveAuthOutcome.NotSupported -> "This document cannot prove that its chip is present."
            is ActiveAuthOutcome.Skipped -> "Chip authentication was not requested."
            is ActiveAuthOutcome.Failed -> outcome.reason
        }
        show(
            ui.screen(
                ui.title("Chip read"),
                ui.body("The document was read and its data hangs together. $aa"),
                ui.body("Making the proof is not built into this version yet."),
                ui.button("Back") { showHome() },
            ),
            back = { showMrz(info) },
        )
    }

    private fun describe(e: Throwable): String = when (e) {
        is RequestException -> "${e.message}. The request was ignored."
        is CertificateException -> "The answer could not be verified against the network's root key, so it was ignored."
        is IcRejectedException -> "The service refused the request: ${e.message}"
        is IcProtocolException, is CandidException -> "The network's answer was not in the expected format."
        is IOException -> "The network could not be reached. Check the connection and try again."
        is IllegalArgumentException -> "This request cannot be used: ${e.message}"
        else -> "Something went wrong: ${e::class.simpleName}"
    }

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun onBackPressed() {
        val back = onBack
        if (back != null) back() else super.onBackPressed()
    }
}
