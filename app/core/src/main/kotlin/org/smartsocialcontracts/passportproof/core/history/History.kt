package org.smartsocialcontracts.passportproof.core.history

import org.smartsocialcontracts.passportproof.core.protocol.Query
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException

/** What became of a proof that left the phone. */
enum class Outcome {
    /** The registry verified the proof and recorded the result. */
    ACCEPTED,
    /** The registry answered that it does not accept the proof. */
    REFUSED,
    /** The proof was sent and the answer was lost on the way back: it may have been recorded. */
    UNCERTAIN,
}

/**
 * One line of the history of what this phone shared: who asked, under which label, what was asked, when, and what became
 * of it. It holds what the request asked, never what the passport answered: no nationality, no dates, no document data.
 */
data class HistoryEntry(
    val timeMs: Long,
    /** The requester's principal, as text. */
    val requester: String,
    /** The registry canister, as text. */
    val registry: String,
    /** The label the requester chose (the request's scope). Theirs, never trusted. */
    val label: String,
    /** What was asked: the request's mask and, for the age question, the minimum age. */
    val mask: Int,
    val minAge: Int,
    val outcome: Outcome,
    /** The registry was not a production one: nothing it recorded is a real verification. */
    val test: Boolean,
) {
    val query get() = Query(mask, minAge)

    companion object {
        fun of(request: RequestInfo, outcome: Outcome, timeMs: Long) = HistoryEntry(
            timeMs, request.requester.toText(), request.registry.toText(), request.scope,
            request.query.mask, request.query.minAge, outcome, request.isTestRegistry,
        )
    }
}

/** The history as the bytes the app encrypts and keeps: newest first. */
object HistoryCodec {
    private const val FORMAT_VERSION = 1

    fun encode(entries: List<HistoryEntry>): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).apply {
            writeByte(FORMAT_VERSION)
            writeInt(entries.size)
            for (e in entries) {
                writeLong(e.timeMs)
                writeUTF(e.requester)
                writeUTF(e.registry)
                writeUTF(e.label)
                writeByte(e.mask)
                writeByte(e.minAge)
                writeByte(e.outcome.ordinal)
                writeBoolean(e.test)
            }
        }
        return out.toByteArray()
    }

    /** Throws [IllegalArgumentException] for bytes that are not a history of this version. */
    fun decode(bytes: ByteArray): List<HistoryEntry> = try {
        val input = DataInputStream(ByteArrayInputStream(bytes))
        require(input.readUnsignedByte() == FORMAT_VERSION) { "Unknown history format" }
        val entries = List(input.readInt().also { require(it in 0..bytes.size) { "Bad history length" } }) {
            HistoryEntry(
                input.readLong(), input.readUTF(), input.readUTF(), input.readUTF(),
                input.readUnsignedByte(), input.readUnsignedByte(),
                Outcome.entries.getOrNull(input.readUnsignedByte()) ?: throw IllegalArgumentException("Unknown outcome"),
                input.readBoolean(),
            )
        }
        require(input.available() == 0) { "Trailing bytes after the history" }
        entries
    } catch (e: IOException) {
        throw IllegalArgumentException("Truncated history", e)
    }
}
