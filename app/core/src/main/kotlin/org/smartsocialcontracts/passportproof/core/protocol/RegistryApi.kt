package org.smartsocialcontracts.passportproof.core.protocol

import org.smartsocialcontracts.passportproof.core.ic.CandidDecoder
import org.smartsocialcontracts.passportproof.core.ic.CandidEncoder
import org.smartsocialcontracts.passportproof.core.ic.CandidException
import org.smartsocialcontracts.passportproof.core.ic.CandidType
import org.smartsocialcontracts.passportproof.core.ic.CandidValue
import org.smartsocialcontracts.passportproof.core.ic.CanisterCalls
import org.smartsocialcontracts.passportproof.core.ic.Principal

/** `Proof` of protocol section 8: a proof, its circuit and its public inputs (32-byte words). */
class ProofData(val circuitId: String, val proof: ByteArray, val publicInputs: ByteArray)

class TreeInfo(val size: Long, val root: ByteArray, val recentRoots: List<ByteArray>)

class LeafInfo(val index: Long, val root: ByteArray)

/** One trust-anchor leaf of the registry: the phone builds its own path to `csca_root` from all of them. */
class CscaEntry(val index: Long, val leaf: ByteArray, val country: String, val notAfter: Long, val fingerprint: ByteArray, val publicKey: ByteArray)

/**
 * The registry's answer when asked for one chunk of one of the files it serves: the HTTP status its `http_request` gives
 * (200, or 404 while the file is not uploaded) and the bytes that came with it.
 */
class FileChunk(val status: Int, val body: ByteArray)

/** How much the chip proved to the registry (protocol section 4). */
enum class ChipAuth(val caseName: String) {
    AA_FRESH("aa_fresh"),
    AA_SKIPPED("aa_skipped"),
    NONE_UNSUPPORTED("none_unsupported"),
}

/** The result the registry recorded for a verified request. */
class Verified(
    val requestId: Long,
    val nullifier: ByteArray,
    val nationality: String?,
    val ageOver: Int?,
    val expiryChecked: Boolean,
    val chipAuth: ChipAuth,
    val verifiedAtNs: Long,
    /** "production", or "test" on a registry installed in test mode: such a result is never a real verification. */
    val environment: String,
) {
    val isTestResult get() = Environment.isTest(environment)
}

/** The registry's `environment` text. Anything but "production" is treated as a test: it is the safe reading. */
object Environment {
    const val PRODUCTION = "production"
    fun isTest(environment: String?) = environment != PRODUCTION
}

/** The registry refused the call (`Err(text)`): for example a replayed or rebound proof. */
class RegistryRefusedException(message: String) : Exception(message) {
    /**
     * This passport already answered this requester and scope: the registry says "this document has already answered a
     * request in this scope (nullifier used)". The app tells that in plain words, because it is not an error to fix.
     */
    val alreadyAnswered get() = message.orEmpty().contains(NULLIFIER_USED)

    private companion object {
        const val NULLIFIER_USED = "nullifier used"
    }
}

/** The registry canister's API as the app uses it (protocol section 8). */
interface RegistryApi {
    val canister: Principal
    fun requestInfo(requestId: Long): RequestInfo?
    fun documentTree(): TreeInfo
    fun leaves(from: Long, limit: Int): List<ByteArray>
    fun cscaEntries(from: Long, limit: Int): List<CscaEntry>
    /** Registers a document for [requestId], which must be an open request of an allowed requester (protocol section 8). */
    fun registerDocument(requestId: Long, proofs: List<ProofData>): LeafInfo
    fun submitProof(requestId: Long, proof: ProofData): Verified

    /** Chunk [chunk] of the file [fileId], as the registry's `http_request` answers `GET /files/<file id>?chunk=<n>`. */
    fun fileChunk(fileId: String, chunk: Int): FileChunk
}

/**
 * [RegistryApi] over the IC client. What the app shows or acts on (`request_info`, the results of `register_document`
 * and `submit_proof`) comes from certified calls. The document tree and its leaves come from plain queries: the proof
 * pins them, since its `tree_root` must be one of the registry's recent roots, so a wrong answer only fails the proof.
 * The files come from plain queries too, and the sha256 the app pins for each is what makes one the right file.
 */
class RegistryClient(private val agent: CanisterCalls, override val canister: Principal) : RegistryApi {
    override fun requestInfo(requestId: Long): RequestInfo? {
        val arg = CandidEncoder.encode(listOf(CandidType.Nat64 to CandidValue.nat(requestId)))
        return RequestInfo.fromCandid(canister, requestId, CandidDecoder.decode(agent.call(canister, "request_info", arg)))
    }

    override fun documentTree(): TreeInfo {
        val record = record(CandidDecoder.decode(agent.query(canister, "document_tree", CandidEncoder.encode(emptyList()))).singleOrNull())
        return TreeInfo(nat64(record, "size"), blob(record, "root"), vec(record, "recent_roots").map { (it as? CandidValue.Blob)?.value ?: bad("recent_roots") })
    }

    override fun leaves(from: Long, limit: Int): List<ByteArray> {
        val arg = CandidEncoder.encode(listOf(CandidType.Nat64 to CandidValue.nat(from), CandidType.Nat32 to CandidValue.nat(limit.toLong())))
        val reply = CandidDecoder.decode(agent.query(canister, "leaves", arg)).singleOrNull() as? CandidValue.Vec ?: bad("leaves")
        return reply.items.map { (it as? CandidValue.Blob)?.value ?: bad("leaves") }
    }

    override fun cscaEntries(from: Long, limit: Int): List<CscaEntry> {
        val arg = CandidEncoder.encode(listOf(CandidType.Nat64 to CandidValue.nat(from), CandidType.Nat32 to CandidValue.nat(limit.toLong())))
        val reply = CandidDecoder.decode(agent.query(canister, "csca_entries", arg)).singleOrNull() as? CandidValue.Vec ?: bad("csca_entries")
        return reply.items.map {
            val r = record(it)
            CscaEntry(nat64(r, "index"), blob(r, "leaf"), (r["country"] as? CandidValue.Text)?.value ?: bad("country"), nat64(r, "not_after"), blob(r, "fingerprint"), blob(r, "public_key"))
        }
    }

    override fun registerDocument(requestId: Long, proofs: List<ProofData>): LeafInfo {
        val arg = CandidEncoder.encode(
            listOf(CandidType.Nat64 to CandidValue.nat(requestId), CandidType.Vec(PROOF_TYPE) to CandidValue.Vec(proofs.map(::proofValue))),
        )
        val ok = result(CandidDecoder.decode(agent.call(canister, "register_document", arg)))
        return LeafInfo(nat64(ok, "index"), blob(ok, "root"))
    }

    override fun submitProof(requestId: Long, proof: ProofData): Verified {
        val arg = CandidEncoder.encode(listOf(CandidType.Nat64 to CandidValue.nat(requestId), PROOF_TYPE to proofValue(proof)))
        val ok = result(CandidDecoder.decode(agent.call(canister, "submit_proof", arg)))
        val chipAuth = (ok["chip_auth"] as? CandidValue.Variant)?.let { v -> ChipAuth.entries.firstOrNull { v.isCase(it.caseName) } } ?: bad("chip_auth")
        return Verified(
            requestId = nat64(ok, "request_id"),
            nullifier = blob(ok, "nullifier"),
            nationality = optional(ok, "nationality")?.let { (it as? CandidValue.Text)?.value ?: bad("nationality") },
            ageOver = optional(ok, "age_over")?.let { (it as? CandidValue.Num)?.value?.toInt() ?: bad("age_over") },
            expiryChecked = (ok["expiry_checked"] as? CandidValue.Bool)?.value ?: bad("expiry_checked"),
            chipAuth = chipAuth,
            verifiedAtNs = nat64(ok, "verified_at_ns"),
            environment = (ok["environment"] as? CandidValue.Text)?.value ?: bad("environment"),
        )
    }

    /**
     * The query the HTTP gateway would send for `GET /files/<file id>?chunk=<n>`, sent by the app itself to the endpoint
     * it uses for everything else. So a download names no host of its own: the gateway's address for a canister carries
     * the canister id in the host name, which every network on the way can read. `certificate_version` is left out (it is
     * optional): the files are not certified.
     */
    override fun fileChunk(fileId: String, chunk: Int): FileChunk {
        val request = CandidValue.record(
            "method" to CandidValue.Text("GET"),
            "url" to CandidValue.Text("/files/$fileId?chunk=$chunk"),
            "headers" to CandidValue.Vec(emptyList()),
            "body" to CandidValue.Blob(ByteArray(0)),
        )
        val reply = record(CandidDecoder.decode(agent.query(canister, "http_request", CandidEncoder.encode(listOf(HTTP_REQUEST_TYPE to request)))).singleOrNull())
        val status = (reply["status_code"] as? CandidValue.Num)?.value ?: bad("status_code")
        return FileChunk(status.toInt(), blob(reply, "body"))
    }

    /** `Result<T, text>` is `variant { Ok : T; Err : text }`. Returns the record of `Ok`, or throws what `Err` says. */
    private fun result(reply: List<CandidValue>): CandidValue.Record {
        val variant = reply.singleOrNull() as? CandidValue.Variant ?: bad("result")
        return when {
            variant.isCase("Ok") -> record(variant.value)
            variant.isCase("Err") -> throw RegistryRefusedException((variant.value as? CandidValue.Text)?.value ?: "The registry refused the call")
            else -> bad("result")
        }
    }

    private fun proofValue(proof: ProofData) = CandidValue.record(
        "circuit_id" to CandidValue.Text(proof.circuitId),
        "proof" to CandidValue.Blob(proof.proof),
        "public_inputs" to CandidValue.Blob(proof.publicInputs),
    )

    private fun record(value: CandidValue?) = value as? CandidValue.Record ?: bad("record")
    private fun nat64(r: CandidValue.Record, name: String) = ((r[name] as? CandidValue.Num)?.value ?: bad(name)).also { if (it.bitLength() > 63) bad(name) }.toLong()
    private fun blob(r: CandidValue.Record, name: String) = (r[name] as? CandidValue.Blob)?.value ?: bad(name)
    private fun vec(r: CandidValue.Record, name: String) = (r[name] as? CandidValue.Vec)?.items ?: bad(name)
    private fun optional(r: CandidValue.Record, name: String) = (r[name] as? CandidValue.Opt ?: bad(name)).value
    private fun bad(what: String): Nothing = throw CandidException("The registry's answer has an unexpected '$what'")

    private companion object {
        val PROOF_TYPE = CandidType.Record(listOf("circuit_id" to CandidType.Text, "proof" to CandidType.Blob, "public_inputs" to CandidType.Blob))
        val HTTP_REQUEST_TYPE = CandidType.Record(
            listOf(
                "method" to CandidType.Text,
                "url" to CandidType.Text,
                "headers" to CandidType.Vec(CandidType.Tuple(listOf(CandidType.Text, CandidType.Text))),
                "body" to CandidType.Blob,
            ),
        )
    }
}
