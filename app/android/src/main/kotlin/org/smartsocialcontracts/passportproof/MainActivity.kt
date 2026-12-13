package org.smartsocialcontracts.passportproof

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings.ACTION_NFC_SETTINGS
import android.security.keystore.UserNotAuthenticatedException
import android.view.TextureView
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import org.smartsocialcontracts.passportproof.camera.BackCamera
import org.smartsocialcontracts.passportproof.camera.CameraFailure
import org.smartsocialcontracts.passportproof.camera.Frame
import org.smartsocialcontracts.passportproof.core.KnownRegistries
import org.smartsocialcontracts.passportproof.core.RegistryPolicy
import org.smartsocialcontracts.passportproof.core.chip.ChipAccessKey
import org.smartsocialcontracts.passportproof.core.chip.ChipChecks
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.chip.ChipEvent
import org.smartsocialcontracts.passportproof.core.chip.ChipException
import org.smartsocialcontracts.passportproof.core.chip.ChipFailure
import org.smartsocialcontracts.passportproof.core.chip.PhotoOutcome
import org.smartsocialcontracts.passportproof.core.documents.Documents
import org.smartsocialcontracts.passportproof.core.documents.RememberedDocument
import org.smartsocialcontracts.passportproof.core.files.Blur
import org.smartsocialcontracts.passportproof.core.files.CircuitPins
import org.smartsocialcontracts.passportproof.core.files.DownloadedCircuits
import org.smartsocialcontracts.passportproof.core.files.FileDownloader
import org.smartsocialcontracts.passportproof.core.files.FileStore
import org.smartsocialcontracts.passportproof.core.flow.DocumentOpening
import org.smartsocialcontracts.passportproof.core.flow.FlowEvent
import org.smartsocialcontracts.passportproof.core.flow.FlowException
import org.smartsocialcontracts.passportproof.core.flow.FlowFailure
import org.smartsocialcontracts.passportproof.core.flow.NoirWitnessBuilder
import org.smartsocialcontracts.passportproof.core.flow.ProofFlow
import org.smartsocialcontracts.passportproof.core.flow.TechnicalDetails
import org.smartsocialcontracts.passportproof.core.flow.UnsupportedDocumentException
import org.smartsocialcontracts.passportproof.core.history.HistoryEntry
import org.smartsocialcontracts.passportproof.core.history.Outcome
import org.smartsocialcontracts.passportproof.core.ic.CertificateVerifier
import org.smartsocialcontracts.passportproof.core.ic.IcAgent
import org.smartsocialcontracts.passportproof.core.ic.IcHttpTransport
import org.smartsocialcontracts.passportproof.core.ic.IcRejectedException
import org.smartsocialcontracts.passportproof.core.ic.Principal
import org.smartsocialcontracts.passportproof.core.photo.FacePhotos
import org.smartsocialcontracts.passportproof.core.mrz.FrameCrop
import org.smartsocialcontracts.passportproof.core.mrz.MrzException
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey
import org.smartsocialcontracts.passportproof.core.mrz.MrzScanner
import org.smartsocialcontracts.passportproof.core.progress.ProofProgress
import org.smartsocialcontracts.passportproof.core.protocol.Consent
import org.smartsocialcontracts.passportproof.core.protocol.RegistryApi
import org.smartsocialcontracts.passportproof.core.protocol.RegistryClient
import org.smartsocialcontracts.passportproof.core.protocol.RegistryRefusedException
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import org.smartsocialcontracts.passportproof.core.protocol.RequestRef
import org.smartsocialcontracts.passportproof.core.protocol.ReturnLink
import org.smartsocialcontracts.passportproof.core.protocol.Verified
import org.smartsocialcontracts.passportproof.core.qr.QrCode
import org.smartsocialcontracts.passportproof.nfc.NfcScan
import org.smartsocialcontracts.passportproof.nfc.NfcState
import org.smartsocialcontracts.passportproof.ocr.TesseractMrzOcr
import org.smartsocialcontracts.passportproof.photo.AndroidPhotoMaker
import org.smartsocialcontracts.passportproof.store.DeviceAuth
import org.smartsocialcontracts.passportproof.store.DocumentFiles
import org.smartsocialcontracts.passportproof.store.FirstVersionOpening
import org.smartsocialcontracts.passportproof.store.HistoryStore
import org.smartsocialcontracts.passportproof.store.Settings
import org.smartsocialcontracts.passportproof.ui.CameraScreen
import org.smartsocialcontracts.passportproof.ui.DocumentActions
import org.smartsocialcontracts.passportproof.ui.Failure
import org.smartsocialcontracts.passportproof.ui.FilesActions
import org.smartsocialcontracts.passportproof.ui.FilesState
import org.smartsocialcontracts.passportproof.ui.FrameGuideView
import org.smartsocialcontracts.passportproof.ui.HistoryActions
import org.smartsocialcontracts.passportproof.ui.HomeActions
import org.smartsocialcontracts.passportproof.ui.MrzActions
import org.smartsocialcontracts.passportproof.ui.MrzScreen
import org.smartsocialcontracts.passportproof.ui.PhotoRead
import org.smartsocialcontracts.passportproof.ui.ProveActions
import org.smartsocialcontracts.passportproof.ui.ProvingScreen
import org.smartsocialcontracts.passportproof.ui.Remember
import org.smartsocialcontracts.passportproof.ui.ReturnTo
import org.smartsocialcontracts.passportproof.ui.ScanActions
import org.smartsocialcontracts.passportproof.ui.ScanState
import org.smartsocialcontracts.passportproof.ui.Ui
import org.smartsocialcontracts.passportproof.ui.WithoutChipActions
import org.smartsocialcontracts.passportproof.ui.Words
import org.smartsocialcontracts.passportproof.ui.addDocumentScreen
import org.smartsocialcontracts.passportproof.ui.cameraScreen
import org.smartsocialcontracts.passportproof.ui.consentScreen
import org.smartsocialcontracts.passportproof.ui.documentPickerScreen
import org.smartsocialcontracts.passportproof.ui.documentScreen
import org.smartsocialcontracts.passportproof.ui.documentsScreen
import org.smartsocialcontracts.passportproof.ui.doneScreen
import org.smartsocialcontracts.passportproof.ui.downloadScreen
import org.smartsocialcontracts.passportproof.ui.failureScreen
import org.smartsocialcontracts.passportproof.ui.fetchingScreen
import org.smartsocialcontracts.passportproof.ui.filesScreen
import org.smartsocialcontracts.passportproof.ui.historyScreen
import org.smartsocialcontracts.passportproof.ui.homeScreen
import org.smartsocialcontracts.passportproof.ui.licencesScreen
import org.smartsocialcontracts.passportproof.ui.mrzScreen
import org.smartsocialcontracts.passportproof.ui.proveScreen
import org.smartsocialcontracts.passportproof.ui.renameScreen
import org.smartsocialcontracts.passportproof.ui.scanScreen
import org.smartsocialcontracts.passportproof.ui.unsupportedScreen
import org.smartsocialcontracts.passportproof.ui.versionScreen
import org.smartsocialcontracts.passportproof.ui.withoutChipScreen
import java.io.File
import java.io.InterruptedIOException
import java.security.GeneralSecurityException
import java.util.concurrent.Executors

private const val REQUEST_CAMERA = 1
private const val LICENCES = "THIRD_PARTY_LICENSES.md"

/**
 * One activity, one screen at a time. It decides which screen comes next and does the work between them; what a screen
 * looks like is in `ui/`. Nothing of the passport is kept past the request, unless the user asks to remember the
 * document (R1).
 */
class MainActivity : Activity() {
    private val ui by lazy { Ui(this) }
    private val words by lazy { Words(this) }
    private val worker = Executors.newSingleThreadExecutor()
    private val clock = Handler(Looper.getMainLooper())
    private lateinit var config: AppConfig
    private val scan by lazy { NfcScan(this, worker) }
    private var scanning = false
    private val settings by lazy { Settings(this) }
    private val history by lazy { HistoryStore(this) }
    private val documents by lazy { Documents(DocumentFiles(this), FirstVersionOpening(this)) }
    private val facePhotos by lazy { FacePhotos(AndroidPhotoMaker()) }
    private val auth by lazy { DeviceAuth(this) }

    /** The compiled circuits the app has fetched: public files, in a folder of its own that the system does not back up. */
    private val fileStore by lazy { FileStore(File(noBackupFilesDir, "circuits")) }

    /**
     * The registry of the request that was opened last. "Download everything" fetches from it; without one, from the
     * first registry this build lists. (A debug build pointed at a local replica has no list: its registry is the link's.)
     */
    private var lastRegistry: Principal? = null

    /** The remembered documents while they are open: from the user's confirming the screen lock until the home screen. */
    private var unlocked: List<RememberedDocument>? = null

    /** The remembered document the user said they are about to read, if they chose one. */
    private var chosen: RememberedDocument? = null

    /** What opened the chip that was read last: what a remembered document keeps, if the user lets it. Cleared at home. */
    private var readWith: ChipAccessKey? = null

    /** The remembered document whose photo is being read now ("Read the photo now"), if that is what the chip is read for. */
    private var photoTarget: RememberedDocument? = null

    /** The photo switch of the screen that adds a passport: asked for on that screen, kept while the details are typed again. */
    private var addPhoto = false

    /** Whether the chip being read is asked for its photo (R9); set when the details are accepted, used by every try of that read. */
    private var photoAsked = false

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
        clock.removeCallbacksAndMessages(null)
        worker.shutdownNow()
        super.onDestroy()
    }

    /** A link opened by the system starts the request at once; a plain launch shows the home screen. */
    private fun open(intent: Intent?) {
        config = AppConfig.from(applicationInfo, intent)
        val ref = intent?.data?.toString()?.let(RequestRef::parse)
        if (ref != null) fetch(ref) else showHome()
    }

    /**
     * Counts the screens shown: work that finishes later (the photo being decoded, a download) goes on only if the user is
     * still on the screen that asked for it. The worker thread reads it too.
     */
    @Volatile
    private var screenNumber = 0

    /** What the back button does on the screen being shown; null leaves the app. */
    private var onBack: (() -> Unit)? = null

    /**
     * Shows a screen. [stayAwake] keeps the display on while it is up, for the two waits the user cannot hurry: the chip
     * read and the proof. Every other screen lets the display sleep again.
     */
    private fun show(view: View, back: (() -> Unit)? = null, landscape: Boolean = false, stayAwake: Boolean = false) {
        screenNumber++
        stopScan()
        stopCamera()
        clock.removeCallbacksAndMessages(null)
        onBack = back
        requestedOrientation = if (landscape) ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE else ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
        if (stayAwake) window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) else window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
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

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        auth.onResult(requestCode, resultCode)
    }

    // Home, and what leads away from it.

    private fun showHome(problem: Failure? = null, remark: String? = null, typed: String = "") {
        unlocked = null
        forgetPhotoChoices()
        readWith = null
        val actions = HomeActions(
            scan = { withCamera(::showCodeCamera) { showHome(Failure(getString(R.string.qr_denied))) } },
            open = { link ->
                val ref = RequestRef.parse(link)
                if (ref == null) showHome(Failure(getString(R.string.home_not_a_link)), typed = link) else fetch(ref)
            },
            documents = ::openDocuments,
            addDocument = { if (auth.available) showMrz(info = null) else openDocuments() },
            history = ::showHistory,
            about = { showLicences() },
        )
        // A phone without a screen lock cannot have the list, so what a first version of the app left cannot move into
        // it. That file holds DG1 under a key that asks for nothing: it is deleted, and the user is told.
        val deleted = !auth.available && documents.dropFirstVersion()
        val said = remark ?: getString(R.string.documents_first_version_deleted).takeIf { deleted }
        val view = homeScreen(ui, typed, problem, said, documents.count, settings.historyOn, version(), actions)
        show(view)
        problem?.let { view.announceForAccessibility(it.text) }
    }

    @Suppress("DEPRECATION") // The form that takes a flags object needs API 33; the app supports 24.
    private fun version(): String = packageManager.getPackageInfo(packageName, 0).versionName.orEmpty()

    /** The notices the licences of JMRTD and SCUBA (LGPL) and the others require, and their full texts. */
    private fun showLicences(file: String = LICENCES) {
        val text = assets.open("licenses/$file").bufferedReader().use { it.readText() }
        val texts = listOf(
            "Apache-2.0.txt", "LGPL-3.0.txt", "GPL-3.0.txt", "LGPL-2.1.txt", "Tesseract-Apache-2.0-LICENSE.txt", "Leptonica.txt",
            "libjpeg-IJG-README.txt", "libpng.txt", "Doubango-tesseractMRZ-BSD-3-Clause.txt", "OpenJPEG-BSD-2-Clause.txt",
        )
        val files = if (file == LICENCES) texts.map { name -> name.removeSuffix(".txt").replace('-', ' ') to { showLicences(name) } } else emptyList()
        val back = { if (file == LICENCES) showHome() else showLicences() }
        val pins = CircuitPins.ALL.values
        val proofFiles = if (file == LICENCES) getString(R.string.files_count, fileStore.count(pins), pins.size) to { showFiles() } else null
        val version = if (file == LICENCES) BuildDetails.of(this, config).shortVersion to ::showVersion else null
        show(licencesScreen(ui, text, files, version, proofFiles, back), back)
    }

    private fun showVersion() {
        val rows = BuildDetails.of(this, config).rows(::getString)
        val back = { showLicences() }
        show(versionScreen(ui, rows, onCopy = { copy(getString(R.string.version_title), BuildDetails.asText(rows)) }, back), back)
    }

    private fun copy(name: String, text: String) = getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText(name, text))

    // The proof files: the compiled circuits, fetched from the registry when a document needs them, or all at once here.

    /** The circuits as this phone has them, fetched from [registry] where they are missing. */
    private fun circuits(registry: RegistryApi) = DownloadedCircuits(fileStore, FileDownloader(registry::fileChunk), Blur(settings.downloadSeed)::with)

    private fun registry(canister: Principal): RegistryApi =
        RegistryClient(IcAgent(config.baseUrl, IcHttpTransport(config.allowLocal), CertificateVerifier(config.rootKey)), canister)

    private fun showFiles(problem: Failure? = null) {
        val pins = CircuitPins.ALL.values
        val state = FilesState(fileStore.count(pins), pins.size, words.megabytes(fileStore.bytes), words.megabytes(pins.sumOf { it.bytes }))
        val from = lastRegistry ?: KnownRegistries.canisterIds.firstOrNull()?.let(Principal::fromText)
        val actions = FilesActions(
            downloadAll = from?.let { { downloadAll(it) } },
            delete = {
                fileStore.clear()
                showFiles()
            },
            back = { showLicences() },
        )
        show(filesScreen(ui, state, problem, actions), back = { showLicences() })
    }

    /**
     * Fetches every circuit, so that no document needs a download later. It goes on only while its screen is the one
     * shown: stopping it, or leaving the screen any other way, ends it at the next chunk and keeps what has arrived.
     */
    private fun downloadAll(from: Principal) {
        val screen = downloadScreen(ui, onStop = { showFiles() })
        show(screen.view, back = { showFiles() }, stayAwake = true)
        val shown = screenNumber
        worker.execute {
            val failure = try {
                circuits(registry(from)).fetchAll { done, total ->
                    if (screenNumber != shown) throw InterruptedIOException()
                    runOnUiThread { if (screenNumber == shown) screen.status.text = getString(R.string.files_downloading, words.megabytes(done), words.megabytes(total)) }
                }
                null
            } catch (e: Exception) {
                e
            }
            runOnUiThread { if (!isDestroyed && screenNumber == shown) showFiles(failure?.let(words::of)) }
        }
    }

    private fun showHistory() {
        val actions = HistoryActions(
            keep = { on -> settings.historyOn = on; showHistory() },
            delete = { entry -> history.delete(entry); showHistory() },
            deleteAll = { history.clear(); showHistory() },
            back = ::showHome,
        )
        show(historyScreen(ui, words, settings.historyOn, history.entries(), actions), back = ::showHome)
    }

    /** Notes what became of a proof that left the phone, if the user keeps a history. A history that cannot be written must not stop the request. */
    private fun note(info: RequestInfo, outcome: Outcome) {
        if (!settings.historyOn) return
        try {
            history.add(HistoryEntry.of(info, outcome, System.currentTimeMillis()))
        } catch (e: GeneralSecurityException) {
            // The phone's key store refused: the entry is lost, the proof is not.
        }
    }

    /** Nothing about a photo is carried from one thing the user does to the next. */
    private fun forgetPhotoChoices() {
        chosen = null
        photoTarget = null
        addPhoto = false
        photoAsked = false
    }

    // My documents: the documents the user chose to remember, behind the phone's screen lock.

    /**
     * Asks for the screen lock and opens the remembered documents. The first time after an update from the first
     * version, the one document that version kept moves into the list.
     */
    private fun unlockDocuments(onOpen: () -> Unit, onLocked: () -> Unit) {
        auth.ask(getString(R.string.documents_unlock), getString(R.string.documents_unlock_text)) { confirmed ->
            if (!confirmed) return@ask onLocked()
            try {
                documents.moveFirstVersion()
                unlocked = documents.all()
                onOpen()
            } catch (e: GeneralSecurityException) {
                onLocked()
            }
        }
    }

    private fun openDocuments() {
        if (!auth.available) {
            unlocked = emptyList()
            return showDocuments()
        }
        unlockDocuments(onOpen = ::showDocuments, onLocked = { showHome(remark = getString(R.string.documents_locked)) })
    }

    private fun showDocuments(remark: String? = null) {
        forgetPhotoChoices()
        val actions = DocumentActions(
            add = if (auth.available) { { showMrz(info = null) } } else null,
            showName = { document, show -> change { documents.showName(document, show) } },
            keepChipKey = { document, keep -> change { documents.keepChipKey(document, keep) } },
            answerWithoutChip = { document, answer -> change { documents.answerWithoutChip(document, answer) } },
            showPhoto = { document, show -> change { documents.showPhoto(document, show) } },
            readPhoto = ::readPhoto,
            open = { document -> show(documentScreen(ui, words, document, ::showDocuments), back = ::showDocuments) },
            rename = { document -> show(renameScreen(ui, document, { name -> change { documents.rename(document, name) } }, ::showDocuments), back = ::showDocuments) },
            delete = { document ->
                documents.delete(document)
                unlocked = unlocked.orEmpty().filterNot { it.id == document.id }
                showDocuments()
            },
            deleteAll = {
                documents.deleteAll()
                unlocked = emptyList()
                showDocuments()
            },
            back = ::showHome,
        )
        show(documentsScreen(ui, words, unlocked.orEmpty(), auth.available, kept = documents.count, remark = remark, actions = actions), back = ::showHome)
    }

    /** Reads the chip of a document whose photo the user turned on, to keep the photo. The details are typed again: they are not kept. */
    private fun readPhoto(document: RememberedDocument) {
        chosen = document
        photoTarget = document
        photoAsked = true
        // A document that keeps how to open its chip goes straight to the chip; otherwise the details are typed again.
        document.chipKey?.let { showScan(info = null, it, savedFor = document) } ?: showMrz(info = null)
    }

    /**
     * Changes a remembered document and shows the list again, with what [remark] says of the result. The key works only
     * for a short time after the screen lock was confirmed; if that has run out, the user is asked once more and the
     * change is made then.
     */
    private fun change(remark: (RememberedDocument) -> String? = { null }, action: () -> RememberedDocument) {
        try {
            val changed = action()
            unlocked = unlocked.orEmpty().map { if (it.id == changed.id) changed else it }
            showDocuments(remark(changed))
        } catch (e: UserNotAuthenticatedException) {
            unlockDocuments(onOpen = { change(remark, action) }, onLocked = ::showDocuments)
        } catch (e: GeneralSecurityException) {
            showHome(Failure(getString(R.string.error_documents)))
        }
    }

    // A request: fetch it, ask the user, read the passport, prove.

    private fun fetch(ref: RequestRef) {
        // A link can name any canister; the app answers only the registries it was built for, before it asks anything.
        RegistryPolicy().refusal(ref.canister, anyRegistry = config.allowLocal)?.let { return showHome(Failure(words.of(it, ref.canister))) }
        lastRegistry = ref.canister
        show(fetchingScreen(ui, ::showHome), back = ::showHome)
        worker.execute {
            val result = try {
                Result.success(registry(ref.canister).requestInfo(ref.requestId))
            } catch (e: Exception) {
                Result.failure(e)
            }
            runOnUiThread {
                if (isDestroyed) return@runOnUiThread
                result.fold(
                    onSuccess = { info -> if (info == null) showHome(Failure(getString(R.string.home_no_request))) else showConsent(info) },
                    onFailure = { showHome(words.of(it)) },
                )
            }
        }
    }

    private fun showConsent(info: RequestInfo) {
        val consent = Consent.of(info, System.currentTimeMillis())
        val view = consentScreen(ui, words, consent, onApprove = { showMrz(info) }, onDecline = { showHome(remark = getString(R.string.home_declined)) }, onBack = ::showHome)
        show(view, back = ::showHome)
    }

    /**
     * The document's number and dates, typed by hand, read by the camera, or helped by a remembered document. [info] is
     * the request the passport is read for. Without one, here and in the screens that follow, the passport is read to
     * be added to My documents.
     */
    private fun showMrz(info: RequestInfo?, zoneMode: Boolean = false, problem: String? = null, fromCamera: MrzKey? = null) {
        lateinit var screen: MrzScreen
        val back = { if (info == null) leaveAdding() else showConsent(info) }
        val actions = MrzActions(
            next = { read ->
                try {
                    val key = read().accessKey()
                    photoAsked = wantsPhoto(info)
                    showScan(info, key)
                } catch (e: MrzException) {
                    screen.showProblem(words.of(e))
                }
            },
            photo = { addPhoto = it },
            camera = { withCamera({ showZoneCamera(info) }) { showMrz(info, problem = getString(R.string.camera_zone_denied)) } },
            otherWay = { showMrz(info, !zoneMode) },
            choose = if (info != null && chosen == null && documents.count > 0 && auth.available) { { chooseDocument(info) } } else null,
            cancel = { leave(info) },
            back = back,
        )
        val title = getString(
            when {
                photoTarget != null -> R.string.photo_title
                info == null -> R.string.documents_add
                else -> R.string.mrz_title
            },
        )
        // Only when a passport is added is the photo asked for on this screen; for a document that is chosen it is already decided.
        val photoSwitch = if (info == null && photoTarget == null) addPhoto else null
        // Which remembered document is read is known only after the chip: with some remembered and none chosen, say that its key may be saved.
        val mayFillKey = info != null && chosen == null && auth.available && documents.count > 0
        screen = mrzScreen(ui, title, zoneMode, problem, fromCamera, chosen, mayFillKey, photoSwitch, actions)
        show(screen.view, back = back)
    }

    /**
     * Whether the chip is asked for its photo (R9): only if the user said so, for the passport they are adding, or for the
     * document they chose from My documents and turned the photo on for, which has none yet.
     */
    private fun wantsPhoto(info: RequestInfo?): Boolean = when {
        photoTarget != null -> true
        info == null -> addPhoto
        else -> chosen?.photoPending == true
    }

    /** Where cancelling leads: home from a request, and from adding a passport back to where that started. */
    private fun leave(info: RequestInfo?) = if (info == null) leaveAdding() else showHome()

    /** Adding a passport starts from the list when the list is open, and from the home screen when it is empty. */
    private fun leaveAdding() = if (unlocked != null) showDocuments() else showHome()

    /** Lets the user say which remembered document they are about to read. The chip is read all the same. */
    private fun chooseDocument(info: RequestInfo) {
        unlockDocuments(
            onOpen = {
                val pick = { document: RememberedDocument ->
                    chosen = document
                    // A document that may answer without its chip does so only for a request that does not need the chip's own proof.
                    val kept = document.keptOpening().takeUnless { info.query.requiresChipAuth }
                    if (kept != null) showWithoutChip(info, document, kept) else readChosen(info, document)
                }
                show(documentPickerScreen(ui, words, unlocked.orEmpty(), pick, onBack = { showMrz(info) }), back = { showMrz(info) })
            },
            onLocked = { showMrz(info, problem = getString(R.string.documents_locked)) },
        )
    }

    /** Reads the chip of the document the user chose. One that keeps how to open its chip goes straight to the chip: nothing to type or scan. */
    private fun readChosen(info: RequestInfo, document: RememberedDocument) {
        document.chipKey?.let {
            photoAsked = wantsPhoto(info)
            showScan(info, it, savedFor = document)
        } ?: showMrz(info)
    }

    /**
     * The chosen document can answer this request from what the phone keeps of it. Before anything is proved the user is
     * told that the chip will not be read and what the proof will therefore say about the chip, and can have the chip
     * read instead. [mustReadChip] is why the document cannot answer so after all: it is not registered with this registry.
     */
    private fun showWithoutChip(info: RequestInfo, document: RememberedDocument, kept: DocumentOpening, mustReadChip: String? = null) {
        val back = { showMrz(info) }
        val actions = WithoutChipActions(
            start = { runFlow(info, { onEvent -> runWithoutChip(info, kept, onEvent) }) { e, last -> onWithoutChipFailure(info, document, kept, e, last) } },
            readChip = { readChosen(info, document) },
            cancel = ::showHome,
            back = back,
        )
        show(withoutChipScreen(ui, nameOf(document), info.scope, hasChipKey = kept.dg15 != null, mustReadChip, actions), back = back)
    }

    // The camera reads the machine readable zone and the QR code of a request, so that less has to be typed. Typing
    // and pasting always work (R7).

    private var camera: BackCamera? = null
    private var ocr: TesseractMrzOcr? = null
    private val ocrLock = Any()
    private var resumeCamera: (() -> Unit)? = null
    private var cameraAnswer: ((Boolean) -> Unit)? = null

    private fun withCamera(onAllowed: () -> Unit, onDenied: () -> Unit) {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) return onAllowed()
        cameraAnswer = { allowed -> if (allowed) onAllowed() else onDenied() }
        requestPermissions(arrayOf(Manifest.permission.CAMERA), REQUEST_CAMERA)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQUEST_CAMERA) return
        val answer = cameraAnswer
        cameraAnswer = null
        answer?.invoke(grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED)
    }

    /** Shows a camera screen and feeds [onFrame] on the camera's thread until another screen is shown. */
    private fun showCamera(screen: CameraScreen, picture: TextureView, back: () -> Unit, onFailure: (CameraFailure) -> Unit, onFrame: (Frame) -> Unit) {
        show(screen.view, back, landscape = true)
        val start = {
            camera = BackCamera(this, picture, onFrame, onFailure = { failure -> runOnUiThread { if (!isDestroyed) onFailure(failure) } }).also { it.start() }
        }
        resumeCamera = { if (camera == null) start() }
        start()
    }

    /** Runs [action] on the main thread if the camera screen that asked for it is still the one shown. */
    private fun fromCamera(action: () -> Unit) = runOnUiThread { if (!isDestroyed && camera != null) action() }

    private fun showZoneCamera(info: RequestInfo?) {
        val picture = TextureView(this)
        val byHand = { showMrz(info) }
        val screen = cameraScreen(ui, picture, FrameGuideView.ZONE, getString(R.string.camera_zone_picture), getString(R.string.camera_zone_hint), getString(R.string.camera_type_instead), byHand, byHand)
        val scanner = MrzScanner()
        showCamera(screen, picture, byHand, onFailure = { showMrz(info, problem = words.of(it)) }) { frame ->
            try {
                val band = FrameCrop.band(frame.luma, frame.rowStride, frame.width, frame.height, frame.rotation)
                val text = synchronized(ocrLock) { (ocr ?: TesseractMrzOcr(this).also { ocr = it }).recognize(band) }
                scanner.accept(text)?.let { key -> fromCamera { showMrz(info, fromCamera = key) } }
            } catch (e: Exception) {
                fromCamera { showMrz(info, problem = getString(R.string.camera_zone_failed)) }
            }
        }
    }

    /** Reads a request's QR code. What it says goes the way of a pasted link: only a request link is followed. */
    private fun showCodeCamera() {
        val picture = TextureView(this)
        val screen = cameraScreen(ui, picture, FrameGuideView.CODE, getString(R.string.qr_picture), getString(R.string.qr_hint), getString(R.string.qr_paste_instead), { showHome() }, { showHome() })
        showCamera(screen, picture, back = { showHome() }, onFailure = { showHome(Failure(words.of(it))) }) { frame ->
            val text = QrCode.read(frame.luma, frame.rowStride, frame.width, frame.height) ?: return@showCamera
            val ref = RequestRef.parse(text)
            val otherCode = getString(R.string.qr_other_code)
            fromCamera {
                // The same code stays in view frame after frame: say it once, or a screen reader repeats it twice a second.
                if (ref != null) fetch(ref) else if (screen.status.text.toString() != otherCode) screen.status.text = otherCode
            }
        }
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

    // Reading the chip.

    /** Set while the scan screen is up, so that coming back to the app starts listening again. */
    private var resumeScan: (() -> Unit)? = null

    private fun stopScan() {
        resumeScan = null
        if (scanning) scan.stop()
        scanning = false
    }

    /** Waits for the document, reads the chip, and goes on only if what it gave hangs together. */
    private fun showScan(info: RequestInfo?, key: ChipAccessKey, failed: ScanState.Failed? = null, savedFor: RememberedDocument? = null) {
        val state = when (scan.state()) {
            NfcState.ABSENT -> ScanState.NoNfc
            NfcState.DISABLED -> ScanState.NfcOff
            NfcState.READY -> failed ?: ScanState.Listening
        }
        val actions = ScanActions(
            retry = { showScan(info, key, savedFor = savedFor) },
            changeDetails = { showMrz(info) },
            nfcSettings = { startActivity(Intent(ACTION_NFC_SETTINGS)) },
            cancel = { leave(info) },
            back = { showMrz(info) },
        )
        val screen = scanScreen(ui, state, scan.antenna(), savedFor?.let(::nameOf), actions)
        show(screen.view, back = { showMrz(info) }, stayAwake = state == ScanState.Listening)
        // Back from the NFC settings: look again whether it is on now.
        if (state == ScanState.NfcOff) resumeScan = { if (scan.state() == NfcState.READY) showScan(info, key, savedFor = savedFor) }
        if (state != ScanState.Listening) return

        val start = {
            scanning = true
            // Without a request there is no number for the chip to sign: the chip is read, not challenged.
            scan.start(key, info?.aaChallenge, photoAsked, object : NfcScan.Listener {
                override fun onEvent(event: ChipEvent) {
                    runOnUiThread { screen.status?.text = words.of(event) }
                }

                override fun onResult(result: Result<ChipData>) {
                    runOnUiThread { if (!isDestroyed) onChipResult(info, key, savedFor, result) }
                }
            })
        }
        resumeScan = { if (!scanning) start() }
        start()
    }

    private fun onChipResult(info: RequestInfo?, key: ChipAccessKey, savedFor: RememberedDocument?, result: Result<ChipData>) {
        result.fold(
            onSuccess = { data ->
                val problems = ChipChecks.problems(data)
                when {
                    problems.isNotEmpty() -> showScan(info, key, ScanState.Failed(problems.joinToString(" ") { words.of(it) }, wrongDetails = false), savedFor)
                    photoTarget != null -> {
                        readWith = key
                        savePhoto(checkNotNull(photoTarget), data)
                    }
                    else -> {
                        readWith = key
                        if (info == null) showAdd(data) else showProve(info, data)
                    }
                }
            },
            onFailure = { e ->
                val failure = (e as? ChipException)?.failure ?: ChipFailure.OTHER
                // A saved key that does not open the chip: another document, or a renewed one. Typing the details can still do it.
                if (savedFor != null && failure == ChipFailure.ACCESS_DENIED) return@fold showMrz(info, problem = getString(R.string.mrz_saved_refused))
                showScan(info, key, ScanState.Failed(words.of(failure), wrongDetails = failure == ChipFailure.ACCESS_DENIED), savedFor)
            },
        )
    }

    // Adding a passport to My documents, without a request.

    /**
     * A passport was read to be kept, not to answer a request: ask for a nickname and keep what will skip its
     * registration later. Nothing is registered here and nothing is sent: the registry takes a registration only for a
     * request, so the first request answered with this passport registers it.
     */
    private fun showAdd(chip: ChipData, problem: String? = null) {
        val known = unlocked.orEmpty().firstOrNull { it.isFor(chip) }
        val photo = when (chip.photo) {
            is PhotoOutcome.Read -> PhotoRead.READ
            is PhotoOutcome.Failed -> PhotoRead.FAILED
            PhotoOutcome.NotAsked -> PhotoRead.NOT_ASKED
        }
        show(addDocumentScreen(ui, known?.let(::nameOf), photo, problem, onAdd = { wanted -> add(chip, wanted) }, onCancel = ::leaveAdding), back = ::leaveAdding)
    }

    /** The chip of a document whose photo was asked for has been read: keep the photo, if it is that document. */
    private fun savePhoto(target: RememberedDocument, chip: ChipData) {
        when {
            !target.isFor(chip) -> showMrz(info = null, problem = getString(R.string.photo_other_document, nameOf(target)))
            chip.photo !is PhotoOutcome.Read -> showDocuments(getString(R.string.photo_not_read))
            else -> withThumbnail(chip) { thumbnail ->
                change({ saved -> getString(R.string.documents_photo_not_shown).takeIf { saved.photo == null } }) { documents.seen(target, chip, readWith, thumbnail) }
            }
        }
    }

    /**
     * Makes the small picture of the photo [chip] holds, off the main thread (decoding a picture takes a moment on a slow
     * phone), and calls [then] on the main thread with it: null if the chip has no photo, it does not match the SOD, or it
     * cannot be decoded. This is the only way a photo reaches the decoder (`FacePhotos` checks its hash first). If the user
     * has left the screen that asked for it while the picture was being made, [then] is not called: what they asked for is
     * gone with the screen.
     */
    private fun withThumbnail(chip: ChipData, then: (ByteArray?) -> Unit) {
        if (chip.photo !is PhotoOutcome.Read) return then(null)
        val asked = screenNumber
        worker.execute {
            val thumbnail = try {
                facePhotos.thumbnail(chip)
            } catch (e: Exception) {
                null
            }
            runOnUiThread { if (!isDestroyed && asked == screenNumber) then(thumbnail) }
        }
    }

    /** Keeps the passport. Writing to the list needs the screen lock confirmed a moment ago, so it is asked for now. */
    private fun add(chip: ChipData, wanted: Remember) {
        if (wanted.showPhoto) withThumbnail(chip) { thumbnail -> add(chip, wanted, thumbnail) } else add(chip, wanted, thumbnail = null)
    }

    private fun add(chip: ChipData, wanted: Remember, thumbnail: ByteArray?) {
        unlockDocuments(
            onOpen = {
                try {
                    val known = unlocked.orEmpty().any { it.isFor(chip) }
                    var remark: String? = null
                    if (!known) {
                        val added = documents.remember(
                            DocumentOpening.from(chip), wanted.nickname, wanted.showName, readWith, wanted.keepChipKey, wanted.showPhoto, thumbnail, wanted.answerWithoutChip,
                        )
                        unlocked = unlocked.orEmpty() + added
                        // The photo was read but is not a picture this app can decode: it was not kept, and the switch stays on.
                        if (added.photoPending && chip.photo is PhotoOutcome.Read) remark = getString(R.string.documents_photo_not_shown)
                    }
                    showDocuments(remark)
                } catch (e: UnsupportedDocumentException) {
                    showUnsupported(info = null, chip, e)
                } catch (e: Exception) {
                    showAdd(chip, words.of(e).text)
                }
            },
            onLocked = { showAdd(chip, getString(R.string.documents_locked)) },
        )
    }

    private fun nameOf(document: RememberedDocument) = document.nickname.ifEmpty { getString(R.string.document_unnamed) }

    // Proving.

    /** The document is read and hangs together: ask whether to remember it, then register and prove. */
    private fun showProve(info: RequestInfo, chip: ChipData, locked: Boolean = false) {
        val actions = ProveActions(
            start = { remember -> start(info, chip, remember) },
            startWithout = if (locked) { { unlocked = emptyList(); begin(info, chip, remember = null) } } else null,
            cancel = ::showHome,
            back = { showMrz(info) },
        )
        val known = unlocked?.firstOrNull { it.isFor(chip) }
        val notChosen = chosen?.takeIf { !it.isFor(chip) }
        show(proveScreen(ui, words.of(chip.activeAuth), known?.let(::nameOf), notChosen?.let(::nameOf), auth.available, actions), back = { showMrz(info) })
    }

    /** Opens My documents first if this request needs them: to find the document that was read, or to add it. */
    private fun start(info: RequestInfo, chip: ChipData, remember: Remember?) {
        val needed = unlocked == null && auth.available && (remember != null || documents.count > 0)
        if (!needed) return begin(info, chip, remember)
        unlockDocuments(onOpen = { begin(info, chip, remember) }, onLocked = { showProve(info, chip, locked = true) })
    }

    /**
     * Takes the remembered document's opening, or makes a fresh one and remembers the document if the user asked. This
     * happens before the proof, while the key still works after the screen lock; a document that then fails to register
     * is forgotten again ([runFlow]).
     */
    private fun begin(info: RequestInfo, chip: ChipData, remember: Remember?) {
        // The chip may have been asked for its photo because the user chose a document that wants one, and then be another
        // document. The photo is decoded only for a remembered document that is this chip, has its switch on and has no photo.
        val wanted = unlocked.orEmpty().firstOrNull { it.isFor(chip) }?.photoPending == true
        if (wanted) withThumbnail(chip) { thumbnail -> begin(info, chip, remember, thumbnail) } else begin(info, chip, remember, thumbnail = null)
    }

    private fun begin(info: RequestInfo, chip: ChipData, remember: Remember?, thumbnail: ByteArray?) {
        // The proof does not need DG2: from here on only the chip without it is passed on.
        val clean = chip.withoutPhoto()
        var added: RememberedDocument? = null
        val opening = try {
            val known = unlocked.orEmpty().firstOrNull { it.isFor(chip) }
            if (known != null) {
                documents.seen(known, chip, readWith, thumbnail).opening(chip)
            } else {
                DocumentOpening.from(chip).also {
                    if (remember != null) {
                        added = documents.remember(it, remember.nickname, remember.showName, readWith, remember.keepChipKey, answerWithoutChip = remember.answerWithoutChip)
                    }
                }
            }
        } catch (e: UserNotAuthenticatedException) {
            // The key's short time ran out between the screen lock and here: ask again.
            unlocked = null
            return start(info, chip, remember)
        } catch (e: Exception) {
            return showFailure(info, clean, e, maybeSent = false)
        }
        runFlow(info, { onEvent -> run(info, clean, opening, onEvent) }) { e, last -> onFlowFailure(info, clean, e, last, added) }
    }

    /**
     * Makes and sends the proof with [answer], showing its steps. [onFailure] is told why it failed, and the last step
     * that was reached.
     */
    private fun runFlow(info: RequestInfo, answer: ProofFlow.((FlowEvent) -> Unit) -> Verified, onFailure: (Throwable, FlowEvent?) -> Unit) {
        val progress = ProofProgress(settings.provingSpeed)
        val screen = ProvingScreen(ui, words)
        var last: FlowEvent? = null
        show(screen.view, back = null, stayAwake = true)
        tick { screen.show(progress.steps()) }
        worker.execute {
            val result = try {
                // The circuits come from the registry of the request, which was checked against this build's list when the link was opened.
                val registry = registry(info.registry)
                val flow = ProofFlow(registry, NativeProverAdapter(this), circuits(registry), NoirWitnessBuilder(), merklePath = ::nativeMerklePath)
                Result.success(
                    flow.answer { event ->
                        runOnUiThread {
                            last = event
                            progress.on(event)
                            screen.show(progress.steps())
                        }
                    },
                )
            } catch (e: Exception) {
                Result.failure(e)
            }
            runOnUiThread {
                if (isDestroyed) return@runOnUiThread
                // What this run measured makes the next run's estimates better, however it ended.
                settings.provingSpeed = progress.speed
                result.fold(
                    onSuccess = {
                        note(info, Outcome.ACCEPTED)
                        showDone(info, it)
                    },
                    onFailure = { onFailure(it, last) },
                )
            }
        }
    }

    /** Calls [update] now and once a second, until another screen is shown. */
    private fun tick(update: () -> Unit) {
        update()
        clock.postDelayed({ tick(update) }, 1000)
    }

    /**
     * Notes what became of a proof that failed, if it had left the phone. The registry answers a proof once, and only the
     * requester can read the result: if the proof was sent and the registry's answer is not a clear refusal, the proof
     * may have been recorded, which is noted as uncertain, and true is returned so that the screen says so.
     */
    private fun noteFailure(info: RequestInfo, e: Throwable, last: FlowEvent?): Boolean {
        val sent = last == FlowEvent.Submitting
        val refused = e is RegistryRefusedException || e is IcRejectedException
        if (sent) note(info, if (refused) Outcome.REFUSED else Outcome.UNCERTAIN)
        return sent && !refused
    }

    private fun onFlowFailure(info: RequestInfo, chip: ChipData, e: Throwable, last: FlowEvent?, added: RememberedDocument?) {
        val maybeSent = noteFailure(info, e, last)
        // A document remembered for this request that never got registered would only be a dead entry in the list.
        val registered = last == FlowEvent.Submitting || last == FlowEvent.Proving
        if (added != null && !registered) {
            documents.delete(added)
            unlocked = unlocked.orEmpty().filterNot { it.id == added.id }
        }
        showFailure(info, chip, e, maybeSent)
    }

    /** The answer without the chip was not made. A document that is not registered goes on to its chip; anything else can be tried again. */
    private fun onWithoutChipFailure(info: RequestInfo, document: RememberedDocument, kept: DocumentOpening, e: Throwable, last: FlowEvent?) {
        val maybeSent = noteFailure(info, e, last)
        if ((e as? FlowException)?.failure == FlowFailure.REGISTERING_NEEDS_CHIP) return showWithoutChip(info, document, kept, mustReadChip = words.of(e).text)
        val again = { showWithoutChip(info, document, kept) }
        show(failureScreen(ui, words.of(e), maybeSent, onRetry = again, onHome = ::showHome, onBack = again), back = again)
    }

    private fun showFailure(info: RequestInfo, chip: ChipData, e: Throwable, maybeSent: Boolean) {
        val unsupported = e as? UnsupportedDocumentException ?: e.cause as? UnsupportedDocumentException
        if (unsupported != null) return showUnsupported(info, chip, unsupported)
        val again = { showProve(info, chip) }
        show(failureScreen(ui, words.of(e), maybeSent, onRetry = again, onHome = ::showHome, onBack = again), back = again)
    }

    /** The document uses something no circuit covers. The details the user can copy name algorithms and key sizes only. */
    private fun showUnsupported(info: RequestInfo?, chip: ChipData, e: UnsupportedDocumentException) {
        val details = TechnicalDetails.of(chip, version())
        val copy = { copy(getString(R.string.unsupported_details), details) }
        val back = { showMrz(info) }
        show(unsupportedScreen(ui, e.message.orEmpty(), details, copy, onHome = ::showHome, onBack = back), back = back)
    }

    /** What the registry recorded, in plain words, and where the user can go back to. */
    private fun showDone(info: RequestInfo, verified: Verified) {
        val sees = listOfNotNull(
            getString(R.string.result_once),
            verified.nationality?.let { getString(R.string.result_nationality, it) },
            verified.ageOver?.let { getString(R.string.result_age, it) },
            getString(if (verified.expiryChecked) R.string.result_not_expired else R.string.result_expiry_unchecked).takeIf { info.query.notExpired },
        )
        val identifier = verified.nullifier.take(8).joinToString("") { "%02x".format(it) }
        // The return link is offered here and nowhere else: this screen is reached only with the registry's verified answer.
        val returnTo = info.returnLink?.let { link -> ReturnTo(link.host) { openReturnLink(link) } }
        val view = doneScreen(ui, info.scope, verified.isTestResult, sees, words.of(verified.chipAuth), identifier, settings.historyOn, returnTo, onHome = ::showHome)
        show(view, back = ::showHome)
    }

    /** The user tapped the way back to the requester: hand the link to whatever app opens links on this phone. */
    private fun openReturnLink(link: ReturnLink) {
        try {
            startActivity(returnIntent(link))
        } catch (e: ActivityNotFoundException) {
            showHome(remark = getString(R.string.done_return_no_app))
        }
    }

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun onBackPressed() {
        val back = onBack
        if (back != null) back() else super.onBackPressed()
    }
}
