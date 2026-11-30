package org.smartsocialcontracts.passportproof.ui

import android.content.Context
import org.smartsocialcontracts.passportproof.R
import org.smartsocialcontracts.passportproof.camera.CameraFailure
import org.smartsocialcontracts.passportproof.core.RegistryRefusal
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipEvent
import org.smartsocialcontracts.passportproof.core.chip.ChipFailure
import org.smartsocialcontracts.passportproof.core.chip.ChipProblem
import org.smartsocialcontracts.passportproof.core.chip.ReadStep
import org.smartsocialcontracts.passportproof.core.files.FileException
import org.smartsocialcontracts.passportproof.core.files.FileFailure
import org.smartsocialcontracts.passportproof.core.flow.FlowException
import org.smartsocialcontracts.passportproof.core.flow.FlowFailure
import org.smartsocialcontracts.passportproof.core.flow.SodException
import org.smartsocialcontracts.passportproof.core.flow.UnknownAuthorityException
import org.smartsocialcontracts.passportproof.core.history.Outcome
import org.smartsocialcontracts.passportproof.core.ic.CandidException
import org.smartsocialcontracts.passportproof.core.ic.CertificateException
import org.smartsocialcontracts.passportproof.core.ic.IcProtocolException
import org.smartsocialcontracts.passportproof.core.ic.IcRejectedException
import org.smartsocialcontracts.passportproof.core.ic.Principal
import org.smartsocialcontracts.passportproof.core.mrz.MrzException
import org.smartsocialcontracts.passportproof.core.mrz.MrzField
import org.smartsocialcontracts.passportproof.core.mrz.MrzProblem
import org.smartsocialcontracts.passportproof.core.progress.ProofStep
import org.smartsocialcontracts.passportproof.core.protocol.Blocked
import org.smartsocialcontracts.passportproof.core.protocol.ChipAuth
import org.smartsocialcontracts.passportproof.core.protocol.Query
import org.smartsocialcontracts.passportproof.core.protocol.RegistryRefusedException
import org.smartsocialcontracts.passportproof.core.protocol.RequestException
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import java.io.IOException
import java.security.GeneralSecurityException
import java.text.DateFormat
import java.text.ParseException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * What went wrong, for the screen: a sentence in the user's language and, where the layer below has more to say, its
 * own text as a technical detail. That text is English: it comes from the registry, the network or the app's checks,
 * and is for whoever the user asks for help.
 */
class Failure(val text: String, val detail: String? = null)

/**
 * The app's words for what the core reports as codes, in the user's language (res/values/strings.xml and its
 * translations). The core has no sentences of its own for the user: it names what happened, this class says it.
 */
class Words(private val context: Context) {
    private fun text(id: Int, vararg args: Any): String = context.getString(id, *args)

    /** One sentence per thing the request asks, for the consent screen (R6). */
    fun asks(query: Query): List<String> = listOfNotNull(
        text(R.string.ask_nationality).takeIf { query.nationality },
        text(R.string.ask_age, query.minAge).takeIf { query.ageAtLeast },
        text(R.string.ask_not_expired).takeIf { query.notExpired },
        text(R.string.ask_chip).takeIf { query.requiresChipAuth },
    ).ifEmpty { listOf(text(R.string.ask_nothing)) }

    /** The same, in a few words each, for the history. */
    fun asked(query: Query): List<String> = listOfNotNull(
        text(R.string.asked_nationality).takeIf { query.nationality },
        text(R.string.asked_age, query.minAge).takeIf { query.ageAtLeast },
        text(R.string.asked_not_expired).takeIf { query.notExpired },
        text(R.string.asked_chip).takeIf { query.requiresChipAuth },
    ).ifEmpty { listOf(text(R.string.asked_nothing)) }

    /** Why a request for [registry] is not answered. */
    fun of(refusal: RegistryRefusal, registry: Principal): String = when (refusal) {
        RegistryRefusal.NONE_CONFIGURED -> text(R.string.registry_none)
        RegistryRefusal.NOT_LISTED -> text(R.string.registry_not_listed, registry.toText())
    }

    fun of(blocked: Blocked): String = text(
        when (blocked) {
            Blocked.UNKNOWN_QUESTION -> R.string.blocked_unknown
            Blocked.EXPIRED -> R.string.blocked_expired
            Blocked.NOT_OPEN -> R.string.blocked_not_open
        },
    )

    fun of(e: MrzException): String {
        val field = when (e.field) {
            MrzField.DOCUMENT_NUMBER -> text(R.string.mrz_number)
            MrzField.BIRTH_DATE -> text(R.string.mrz_birth)
            MrzField.EXPIRY_DATE -> text(R.string.mrz_expiry)
            MrzField.PERSONAL_NUMBER -> text(R.string.mrz_personal_number)
            MrzField.WHOLE_ZONE -> text(R.string.mrz_whole_zone)
            null -> null
        }
        return when (e.problem) {
            MrzProblem.DOCUMENT_NUMBER -> text(R.string.mrz_problem_number)
            MrzProblem.CAN -> text(R.string.mrz_problem_can)
            MrzProblem.DATE_FORMAT -> text(R.string.mrz_problem_date_format, field.orEmpty())
            MrzProblem.DATE_INVALID -> text(R.string.mrz_problem_date_invalid, field.orEmpty())
            MrzProblem.CHECK_DIGIT -> if (field == null) text(R.string.mrz_problem_check_any) else text(R.string.mrz_problem_check, field)
            MrzProblem.ZONE_SHAPE -> text(R.string.mrz_problem_shape)
            MrzProblem.LONG_DOCUMENT_NUMBER -> text(R.string.mrz_problem_long)
        }
    }

    fun of(failure: CameraFailure): String = text(
        when (failure) {
            CameraFailure.NO_BACK_CAMERA -> R.string.camera_none
            CameraFailure.NO_PICTURE_SIZE -> R.string.camera_no_size
            CameraFailure.NOT_OPENED -> R.string.camera_not_opened
            CameraFailure.NOT_STARTED -> R.string.camera_not_started
        },
    )

    fun of(event: ChipEvent): String = when (event) {
        is ChipEvent.Retrying -> text(R.string.scan_retrying, event.attempt + 1, event.maxAttempts)
        is ChipEvent.Step -> text(
            when (event.step) {
                ReadStep.CONNECTING -> R.string.scan_connecting
                ReadStep.UNLOCKING -> R.string.scan_unlocking
                ReadStep.READING_COM -> R.string.scan_reading_list
                ReadStep.READING_SOD -> R.string.scan_reading_security
                ReadStep.READING_DG1 -> R.string.scan_reading_data
                ReadStep.READING_DG15 -> R.string.scan_reading_key
                ReadStep.ACTIVE_AUTHENTICATION -> R.string.scan_checking_chip
                ReadStep.READING_PHOTO -> R.string.scan_reading_photo
                ReadStep.DONE -> R.string.scan_done
            },
        )
    }

    /** The hint that fits why reading the chip failed: what the user can do about it. */
    fun of(failure: ChipFailure): String = text(
        when (failure) {
            ChipFailure.CONNECTION_LOST -> R.string.scan_lost
            ChipFailure.TIMEOUT -> R.string.scan_timeout
            ChipFailure.ACCESS_DENIED -> R.string.scan_denied
            ChipFailure.UNSUPPORTED -> R.string.scan_not_a_document
            ChipFailure.OTHER -> R.string.scan_other
        },
    )

    fun of(problem: ChipProblem): String = text(
        when (problem) {
            ChipProblem.SECURITY_FILE_UNREADABLE -> R.string.chip_problem_security_file
            ChipProblem.UNKNOWN_HASH -> R.string.chip_problem_hash
            ChipProblem.DATA_MISMATCH -> R.string.chip_problem_data
            ChipProblem.KEY_MISMATCH -> R.string.chip_problem_key
            ChipProblem.KEY_NOT_READ -> R.string.chip_problem_key_missing
            ChipProblem.SETTINGS_MISMATCH -> R.string.chip_problem_settings
            ChipProblem.ANSWER_INVALID -> R.string.chip_problem_answer
            ChipProblem.PHOTO_MISMATCH -> R.string.chip_problem_photo
        },
    )

    fun of(step: ProofStep): String = text(
        when (step) {
            ProofStep.PREPARE -> R.string.step_prepare
            ProofStep.DOWNLOAD -> R.string.step_download
            ProofStep.PROVE_CERTIFICATE -> R.string.step_certificate
            ProofStep.PROVE_SIGNATURE -> R.string.step_signature
            ProofStep.PROVE_DATA -> R.string.step_data
            ProofStep.REGISTER -> R.string.step_register
            ProofStep.PROVE_REQUEST -> R.string.step_request
            ProofStep.SEND -> R.string.step_send
        },
    )

    fun of(outcome: Outcome): String = text(
        when (outcome) {
            Outcome.ACCEPTED -> R.string.outcome_accepted
            Outcome.REFUSED -> R.string.outcome_refused
            Outcome.UNCERTAIN -> R.string.outcome_uncertain
        },
    )

    /** What the chip did when it was read, before any proof. */
    fun of(outcome: ActiveAuthOutcome): String = text(
        when (outcome) {
            is ActiveAuthOutcome.Done -> R.string.prove_chip_done
            is ActiveAuthOutcome.NotSupported -> R.string.prove_chip_no_key
            is ActiveAuthOutcome.Skipped -> R.string.prove_chip_not_asked
            is ActiveAuthOutcome.Failed -> R.string.prove_chip_no_answer
        },
    )

    /** What the level of chip proof in a result means, in plain words. */
    fun of(chipAuth: ChipAuth): String = text(
        when (chipAuth) {
            ChipAuth.AA_FRESH -> R.string.chip_fresh
            ChipAuth.AA_SKIPPED -> R.string.chip_skipped
            ChipAuth.NONE_UNSUPPORTED -> R.string.chip_none
        },
    )

    fun of(e: Throwable): Failure = when (e) {
        is FlowException -> Failure(
            text(
                when (e.failure) {
                    FlowFailure.NOT_REGISTERED -> R.string.flow_not_registered
                    FlowFailure.TREE_CHANGED -> R.string.flow_tree_changed
                    FlowFailure.TREE_INCOMPLETE -> R.string.flow_tree_incomplete
                    FlowFailure.NO_CHIP_KEY -> R.string.flow_no_chip_key
                    FlowFailure.CHIP_NOT_ASKED -> R.string.flow_chip_not_asked
                    FlowFailure.CHIP_DID_NOT_ANSWER -> R.string.flow_chip_no_answer
                    FlowFailure.CHIP_NEEDED -> R.string.flow_chip_needed
                    FlowFailure.REGISTERING_NEEDS_CHIP -> R.string.flow_registering_needs_chip
                },
            ),
        )
        is FileException -> Failure(
            text(
                when (e.failure) {
                    FileFailure.NOT_SERVED -> R.string.error_files_not_served
                    FileFailure.NOT_THE_FILE -> R.string.error_files_wrong
                },
            ),
            e.message,
        )
        is UnknownAuthorityException -> Failure(text(R.string.error_authority))
        is ProverException -> Failure(text(R.string.error_proof), e.message)
        is SodException -> Failure(text(R.string.error_security_file), e.message)
        is RequestException -> Failure(text(R.string.error_request), e.message)
        is CertificateException -> Failure(text(R.string.error_certificate), e.message)
        is IcRejectedException -> Failure(text(R.string.error_rejected), e.message)
        is RegistryRefusedException -> Failure(text(if (e.alreadyAnswered) R.string.error_already_answered else R.string.error_refused), e.message)
        is IcProtocolException, is CandidException -> Failure(text(R.string.error_format), e.message)
        is GeneralSecurityException -> Failure(text(R.string.error_documents))
        is IOException -> Failure(text(R.string.error_network))
        is IllegalArgumentException -> Failure(text(R.string.error_unusable), e.message)
        else -> Failure(text(R.string.error_unknown), e::class.simpleName)
    }

    /** "8 s", "1 min 20 s". */
    fun duration(millis: Long): String {
        val seconds = (millis + 500) / 1000
        return if (seconds < 60) text(R.string.time_seconds, seconds.toInt()) else text(R.string.time_minutes, (seconds / 60).toInt(), (seconds % 60).toInt())
    }

    /** Bytes as megabytes with one decimal place, written as the user's language writes numbers. */
    fun megabytes(bytes: Long): String = String.format(Locale.getDefault(), "%.1f", bytes / BYTES_IN_A_MEGABYTE)

    fun time(millis: Long): String = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(millis))

    /** A date of the machine readable zone (YYMMDD, of this century) as the user's language writes dates. */
    fun zoneDate(yymmdd: String): String = try {
        val utc = TimeZone.getTimeZone("UTC")
        val date = SimpleDateFormat("yyyyMMdd", Locale.ROOT).apply { timeZone = utc; isLenient = false }.parse("20$yymmdd")
        if (date == null) yymmdd else DateFormat.getDateInstance(DateFormat.MEDIUM).apply { timeZone = utc }.format(date)
    } catch (e: ParseException) {
        yymmdd
    }

    /**
     * The name of the state a document's three-letter code stands for, in the user's language, or the code itself where
     * it is not a country's ISO code (a test document's UTO, an organisation's).
     */
    fun country(code: String): String {
        if (code == GERMANY_IN_DOCUMENTS) return Locale("", "DE").displayCountry
        val country = Locale.getISOCountries().firstOrNull { Locale("", it).isO3Country.equals(code, ignoreCase = true) }
        return country?.let { Locale("", it).displayCountry } ?: code
    }

    private companion object {
        /** Germany's documents say "D", not the ISO code DEU (ICAO Doc 9303 part 3). */
        const val GERMANY_IN_DOCUMENTS = "D"
        const val BYTES_IN_A_MEGABYTE = 1_000_000.0
    }
}
