package org.smartsocialcontracts.passportproof

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.view.Gravity
import android.view.TextureView
import android.widget.FrameLayout
import android.provider.Settings
import android.widget.CheckBox
import android.widget.TextView
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import org.smartsocialcontracts.passportproof.core.RegistryPolicy
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipChecks
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.chip.ChipEvent
import org.smartsocialcontracts.passportproof.core.chip.ChipException
import org.smartsocialcontracts.passportproof.core.chip.ChipFailure
import org.smartsocialcontracts.passportproof.core.chip.ReadStep
import org.smartsocialcontracts.passportproof.core.flow.FlowEvent
import org.smartsocialcontracts.passportproof.core.flow.FlowException
import org.smartsocialcontracts.passportproof.core.flow.NoirWitnessBuilder
import org.smartsocialcontracts.passportproof.core.flow.ProofFlow
import org.smartsocialcontracts.passportproof.core.flow.SodException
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
import org.smartsocialcontracts.passportproof.core.protocol.ChipAuth
import org.smartsocialcontracts.passportproof.core.protocol.RegistryClient
import org.smartsocialcontracts.passportproof.core.protocol.RegistryRefusedException
import org.smartsocialcontracts.passportproof.core.protocol.Verified
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import org.smartsocialcontracts.passportproof.core.protocol.RequestException
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import org.smartsocialcontracts.passportproof.core.protocol.RequestRef
import org.smartsocialcontracts.passportproof.nfc.NfcScan
import org.smartsocialcontracts.passportproof.ocr.MrzCamera
import org.smartsocialcontracts.passportproof.ocr.TesseractMrzOcr
import org.smartsocialcontracts.passportproof.core.mrz.MrzScanner
import org.smartsocialcontracts.passportproof.nfc.NfcState
import org.smartsocialcontracts.passportproof.ui.Ui
import java.io.IOException
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.Executors

private const val TEST_REGISTRY_WARNING = "Test registry: not a real verification. Nothing that happens with this registry counts as proof of anything."

private const val REQUEST_CAMERA = 1

/** One activity, one screen at a time. State lives in memory only: nothing about the passport is stored (R1). */
class MainActivity : Activity() {
    private val ui by lazy { Ui(this) }
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var config: AppConfig
    private val scan by lazy { NfcScan(this, worker) }
    private var scanning = false
    private val openingStore by lazy { KeystoreOpeningStore(this) }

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

    private fun show(view: View, back: (() -> Unit)? = null, landscape: Boolean = false) {
        stopScan()
        stopCamera()
        onBack = back
        requestedOrientation = if (landscape) ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE else ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
        setContentView(view)
        padForSystemBars(view)
    }

    /**
     * From Android 15 an app that targets API 35 is drawn edge to edge: under the status bar, the camera cutout, the
     * navigation bar and the keyboard (adjustResize no longer resizes it). On the first phone the first line of an
     * error message was hidden at the top. Each screen is padded by those insets; older versions fit the window
     * themselves.
     */
    private fun padForSystemBars(view: View) {
        if (Build.VERSION.SDK_INT < 35) return
        val left = view.paddingLeft
        val top = view.paddingTop
        val right = view.paddingRight
        val bottom = view.paddingBottom
        view.setOnApplyWindowInsetsListener { v, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
            v.setPadding(left + bars.left, top + bars.top, right + bars.right, bottom + bars.bottom)
            insets
        }
        view.requestApplyInsets()
    }

    private fun stopScan() {
        if (scanning) scan.stop()
        scanning = false
    }

    override fun onPause() {
        stopScan()
        stopCamera()
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        resumeScan?.invoke()
        resumeCamera?.invoke()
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
        if (openingStore.exists()) {
            children.add(ui.heading("Remembered document"))
            children.add(ui.body("One document is remembered on this phone, encrypted, so that registering it again is skipped."))
            children.add(ui.button("Forget it now") { openingStore.delete(); showHome("The remembered document was deleted.") })
        }
        children.add(ui.button("About and licences") { showLicences() })
        show(ui.screen(*children.toTypedArray()))
    }

    /** The notices the licences of JMRTD and SCUBA (LGPL) and the others require, and their full texts. */
    private fun showLicences(file: String = "THIRD_PARTY_LICENSES.md") {
        val text = assets.open("licenses/$file").bufferedReader().use { it.readText() }
        val children = mutableListOf<View>(ui.title("About and licences"), ui.body(text))
        if (file == "THIRD_PARTY_LICENSES.md") {
            listOf(
                "Apache-2.0.txt", "LGPL-3.0.txt", "GPL-3.0.txt", "LGPL-2.1.txt", "Tesseract-Apache-2.0-LICENSE.txt", "Leptonica.txt",
                "libjpeg-IJG-README.txt", "libpng.txt", "Doubango-tesseractMRZ-BSD-3-Clause.txt",
            ).forEach { name ->
                children.add(ui.button(name.removeSuffix(".txt").replace('-', ' ')) { showLicences(name) })
            }
        }
        children.add(ui.button("Back") { if (file == "THIRD_PARTY_LICENSES.md") showHome() else showLicences() })
        show(ui.screen(*children.toTypedArray()), back = { if (file == "THIRD_PARTY_LICENSES.md") showHome() else showLicences() })
    }

    private fun fetch(ref: RequestRef) {
        // A link can name any canister; the app answers only the registries it was built for, before it asks anything.
        RegistryPolicy().refusal(ref.canister, anyRegistry = config.allowLocal)?.let { return showHome(it) }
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
        val children = mutableListOf<View>()
        if (consent.testRegistry) children.add(ui.banner(TEST_REGISTRY_WARNING))
        children.addAll(listOf(
            ui.title("A service asks for a proof"),
            ui.heading("Who asks"),
            ui.body("Requester"),
            ui.identifier(consent.requester.toText()),
            ui.body("Service canister"),
            ui.identifier(consent.registry.toText()),
            ui.note("The requester chose this label: “${consent.scope}”"),
            ui.heading("What it asks"),
        ))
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
    private fun showMrz(info: RequestInfo, zoneMode: Boolean = false, message: String? = null, prefill: MrzKey? = null) {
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
            val number = ui.input("Document number", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS).apply { prefill?.let { setText(it.documentNumber) } }
            val numberCheck = ui.input("Check digit (optional)", InputType.TYPE_CLASS_NUMBER)
            val birth = ui.input("Date of birth, YYMMDD", InputType.TYPE_CLASS_NUMBER).apply { prefill?.let { setText(it.birthDate) } }
            val birthCheck = ui.input("Check digit (optional)", InputType.TYPE_CLASS_NUMBER)
            val expiry = ui.input("Date of expiry, YYMMDD", InputType.TYPE_CLASS_NUMBER).apply { prefill?.let { setText(it.expiryDate) } }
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
        if (prefill != null) children.add(ui.note("Read from the camera. Compare each value with your document before you continue."))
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
        children.add(ui.button("Read the zone with the camera") { startCamera(info) })
        children.add(ui.button("Cancel") { showHome() })
        show(ui.screen(*children.toTypedArray()), back = { showConsent(info) })
    }


    // The camera reads the machine readable zone so that nothing has to be typed. Typing always works (R7).

    private var camera: MrzCamera? = null
    private var ocr: TesseractMrzOcr? = null
    private val ocrLock = Any()
    private var resumeCamera: (() -> Unit)? = null
    private var cameraFor: RequestInfo? = null

    private fun startCamera(info: RequestInfo) {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            showCamera(info)
        } else {
            cameraFor = info
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQUEST_CAMERA)
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        val info = cameraFor ?: return
        if (requestCode != REQUEST_CAMERA) return
        if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) showCamera(info)
        else showMrz(info, message = "The camera was not allowed. You can type the details instead.")
    }

    private fun showCamera(info: RequestInfo) {
        val texture = TextureView(this)
        val status = TextView(this).apply {
            text = "Hold the page with the lines of letters and < signs at its bottom inside the frame. Keep it still and well lit."
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.argb(160, 0, 0, 0))
            setPadding(ui.dp(16), ui.dp(8), ui.dp(16), ui.dp(8))
        }
        val cancel = ui.button("Type the details instead") { showMrz(info) }
        val bottom = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            addView(status)
            addView(cancel)
        }
        val root = FrameLayout(this).apply {
            addView(texture, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
            addView(GuideView(this@MainActivity), FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
            addView(bottom, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM))
        }
        show(root, back = { showMrz(info) }, landscape = true)

        val scanner = MrzScanner()
        val start = {
            camera = MrzCamera(
                this, texture,
                onBand = { band ->
                    try {
                        val text = synchronized(ocrLock) { (ocr ?: TesseractMrzOcr(this).also { ocr = it }).recognize(band) }
                        scanner.accept(text)?.let { key -> runOnUiThread { if (!isDestroyed && camera != null) showMrz(info, prefill = key) } }
                    } catch (e: Exception) {
                        runOnUiThread { if (!isDestroyed && camera != null) showMrz(info, message = "Reading with the camera failed. You can type the details instead.") }
                    }
                },
                onFailure = { reason -> runOnUiThread { if (!isDestroyed) showMrz(info, message = reason) } },
            ).also { it.start() }
        }
        resumeCamera = { if (camera == null) start() }
        start()
    }

    private fun stopCamera() {
        resumeCamera = null
        camera?.stop()
        camera = null
        synchronized(ocrLock) {
            ocr?.close()
            ocr = null
        }
    }

    /** The frame in which the zone must lie: the same band as the one that is read. */
    private class GuideView(context: android.content.Context) : View(context) {
        private val line = Paint().apply { color = Color.WHITE; style = Paint.Style.STROKE; strokeWidth = 4f }
        private val shade = Paint().apply { color = Color.argb(110, 0, 0, 0) }

        override fun onDraw(canvas: Canvas) {
            val w = width.toFloat()
            val h = height.toFloat()
            val left = w * 0.04f
            val right = w * 0.96f
            val top = h * 0.30f
            val bottom = h * 0.70f
            canvas.drawRect(0f, 0f, w, top, shade)
            canvas.drawRect(0f, bottom, w, h, shade)
            canvas.drawRect(left, top, right, bottom, line)
        }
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
                else showProve(info, data)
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

    /** The document is read and hangs together: ask whether to remember it, then register and prove. */
    private fun showProve(info: RequestInfo, chip: ChipData) {
        val aa = when (val outcome = chip.activeAuth) {
            is ActiveAuthOutcome.Done -> "The chip answered the authentication challenge."
            is ActiveAuthOutcome.NotSupported -> "This document cannot prove that its chip is present."
            is ActiveAuthOutcome.Skipped -> "Chip authentication was not requested."
            is ActiveAuthOutcome.Failed -> outcome.reason
        }
        val remember = CheckBox(this).apply {
            text = "Remember this document on this phone"
            textSize = 16f
        }
        show(
            ui.screen(
                ui.title("Make the proof"),
                ui.body("The document was read and its data hangs together. $aa"),
                ui.body("The proof is made on this phone. The first time, the document is also registered, which takes longer."),
                remember,
                ui.note("If you remember it, the data that links this phone to its registration is kept encrypted on this phone, so that next time registering is skipped. You can delete it from the home screen with one tap. If not, nothing is stored."),
                ui.button("Start") { runFlow(info, chip, remember.isChecked) },
                ui.button("Cancel") { showHome() },
            ),
            back = { showMrz(info) },
        )
    }

    private fun runFlow(info: RequestInfo, chip: ChipData, remember: Boolean) {
        val status = ui.body("Starting…")
        var lastEvent: FlowEvent? = null
        show(ui.screen(ui.title("Proving"), ui.spinner(""), status, ui.note("Keep the app open. Nothing leaves the phone except the proof.")), back = null)
        worker.execute {
            val result = try {
                val agent = IcAgent(config.baseUrl, IcHttpTransport(config.allowLocal), CertificateVerifier(config.rootKey))
                val flow = ProofFlow(RegistryClient(agent, info.registry), NativeProverAdapter(this), AssetCircuitSource(this), NoirWitnessBuilder(), openingStore, merklePath = ::nativeMerklePath)
                Result.success(flow.run(info, chip, remember) { event -> lastEvent = event; runOnUiThread { (status as TextView).text = describe(event) } })
            } catch (e: Exception) {
                Result.failure(e)
            }
            runOnUiThread {
                if (isDestroyed) return@runOnUiThread
                result.fold(
                    onSuccess = { showResult(info, it) },
                    onFailure = { showFailure(info, chip, describe(it) + afterSubmit(lastEvent, it)) },
                )
            }
        }
    }

    /**
     * The registry answers a proof once, and only the requester can read the result. If the answer was lost on the
     * way back, the proof may have been recorded: say so, and do not suggest sending it again.
     */
    private fun afterSubmit(last: FlowEvent?, e: Throwable): String =
        if (last == FlowEvent.Submitting && (e is IOException || e is IcProtocolException || e is CertificateException)) {
            " The registry may have received the proof. Ask the requester whether it arrived before trying again."
        } else {
            ""
        }

    private fun describe(event: FlowEvent): String = when (event) {
        FlowEvent.CheckingProver -> "Checking the prover…"
        FlowEvent.ReadingTree -> "Reading the registry's document tree…"
        is FlowEvent.Registering -> "Registering the document (step ${event.step} of ${event.of})…"
        FlowEvent.Proving -> "Making the proof…"
        FlowEvent.Submitting -> "Sending the proof…"
    }

    private fun showFailure(info: RequestInfo, chip: ChipData, message: String) {
        show(
            ui.screen(ui.title("The proof was not made"), ui.error(message), ui.note("Nothing was sent."), ui.button("Try again") { showProve(info, chip) }, ui.button("Home") { showHome() }),
            back = { showProve(info, chip) },
        )
    }

    /** What the registry recorded, in plain words. */
    private fun showResult(info: RequestInfo, verified: Verified) {
        val lines = mutableListOf<String>()
        verified.nationality?.let { lines.add("Nationality: $it") }
        verified.ageOver?.let { lines.add("At least $it years old") }
        if (info.query.notExpired) lines.add(if (verified.expiryChecked) "The passport has not expired" else "Expiry was not checked")
        lines.add(
            when (verified.chipAuth) {
                ChipAuth.AA_FRESH -> "The chip proved it was present for this request"
                ChipAuth.AA_SKIPPED -> "The chip's presence was not proven (the document can do it, but this proof did not)"
                ChipAuth.NONE_UNSUPPORTED -> "The chip's presence cannot be proven: this document does not support it"
            },
        )
        val banner = if (verified.isTestResult) listOf(ui.banner(TEST_REGISTRY_WARNING)) else emptyList()
        show(
            ui.screen(
                *banner.toTypedArray(),
                ui.title(if (verified.isTestResult) "Proof accepted by a test registry" else "Proof accepted"),
                ui.body("The registry verified the proof. The requester can now see:"),
                *lines.map { ui.body("• $it") }.toTypedArray(),
                ui.note("Your identifier for this requester: ${verified.nullifier.take(8).joinToString("") { "%02x".format(it) }}… It is the same each time you answer this requester."),
                ui.button("Done") { showHome() },
            ),
            back = { showHome() },
        )
    }

    private fun describe(e: Throwable): String = when (e) {
        is RequestException -> "${e.message}. The request was ignored."
        is CertificateException -> "The answer could not be verified against the network's root key, so it was ignored."
        is IcRejectedException -> "The service refused the request: ${e.message}"
        is RegistryRefusedException -> "The registry refused: ${e.message}"
        is FlowException, is ProverException, is SodException -> e.message ?: "The proof could not be made."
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
