package org.smartsocialcontracts.passportproof.core.protocol

import org.smartsocialcontracts.passportproof.core.ic.CandidValue
import org.smartsocialcontracts.passportproof.core.ic.Principal
import java.math.BigInteger

class RequestException(message: String) : Exception(message)

/**
 * The registry's answer to `request_info` (protocol section 8), after the app has checked that its derived values
 * agree with the request's own fields.
 *
 * Fields read from the Candid record: `requester` (principal), `scope` (text), `mask` and `min_age` (nat8),
 * `expires_at_ns` (nat64), `nonce` (blob), `scope_id` (blob, big-endian, or nat), `binding` (blob),
 * `aa_challenge` (blob), `status` (variant), `environment` (text) and `return_url` (opt text). Other fields are ignored.
 */
class RequestInfo(
    val registry: Principal,
    val requestId: Long,
    val requester: Principal,
    val scope: String,
    val query: Query,
    val expiresAtNs: Long,
    val nonce: ByteArray,
    val scopeId: BigInteger,
    val binding: ByteArray,
    val aaChallenge: ByteArray,
    /** The status case: one of [statusNames]. */
    val status: String,
    /** "production" or "test"; see [Environment]. */
    val environment: String,
    /**
     * Where the requester would like the user sent after an answer, if the request names a link that passes the app's
     * own check. It is not part of the binding: the requester's claim, and nothing more ([ReturnLink]).
     */
    val returnLink: ReturnLink? = null,
) {
    val isTestRegistry get() = Environment.isTest(environment)

    companion object {
        /** The cases of `RequestStatus` in canisters/registry/registry.did; RegistryDidTest fails if they change. */
        val statusNames = listOf("Open", "Verifying", "Verified", "Superseded", "Expired", "Failed")

        /** Parses and cross-checks the reply of `request_info`. Throws [RequestException] with a user-readable reason. */
        fun fromCandid(registry: Principal, requestId: Long, reply: List<CandidValue>): RequestInfo? {
            val opt = reply.singleOrNull() as? CandidValue.Opt ?: throw RequestException("The registry answered in an unexpected format")
            val record = opt.value as? CandidValue.Record ?: return null
            fun field(name: String) = record[name] ?: throw RequestException("The request has no field '$name'")
            fun nat(name: String) = (field(name) as? CandidValue.Num)?.value ?: throw RequestException("Field '$name' is not a number")
            fun blob(name: String) = (field(name) as? CandidValue.Blob)?.value ?: throw RequestException("Field '$name' is not a blob")

            val mask = nat("mask").also { if (it.bitLength() > 8) throw RequestException("Field 'mask' is out of range") }.toInt()
            val minAge = nat("min_age").also { if (it.bitLength() > 8) throw RequestException("Field 'min_age' is out of range") }.toInt()
            val expiresAtNs = nat("expires_at_ns").also { if (it.bitLength() > 63) throw RequestException("Field 'expires_at_ns' is out of range") }.toLong()
            val requester = (field("requester") as? CandidValue.Principal)?.value ?: throw RequestException("Field 'requester' is not a principal")
            val scope = (field("scope") as? CandidValue.Text)?.value ?: throw RequestException("Field 'scope' is not text")
            val scopeId = when (val raw = field("scope_id")) {
                is CandidValue.Num -> raw.value
                is CandidValue.Blob -> BigInteger(1, raw.value)
                else -> throw RequestException("Field 'scope_id' has an unexpected type")
            }
            val info = RequestInfo(
                registry, requestId, requester, scope, Query(mask, minAge), expiresAtNs, blob("nonce"), scopeId,
                blob("binding"), blob("aa_challenge"), statusName(record["status"]),
                (record["environment"] as? CandidValue.Text)?.value ?: "unknown",
                // A registry from before the field has none, and a link the app's own rules refuse is as good as none.
                ((record["return_url"] as? CandidValue.Opt)?.value as? CandidValue.Text)?.value?.let(ReturnLink::of),
            )
            info.checkConsistency()
            return info
        }

        private fun statusName(value: CandidValue?): String {
            val variant = value as? CandidValue.Variant ?: throw RequestException("The request has no status")
            return statusNames.firstOrNull { variant.isCase(it) }
                ?: throw RequestException("The request is in a state this version of the app does not know. Update the app")
        }
    }

    /**
     * Recomputes scope id, binding and AA challenge from the request fields. The proof will be bound to the values
     * the app computes, so any disagreement with the registry's own numbers means the registry and the app do not
     * read the request the same way, and a proof would be rejected or, worse, mean something else.
     */
    private fun checkConsistency() {
        if (nonce.size != 32) throw RequestException("The request nonce is not 32 bytes")
        val scopeId = Protocol.scopeId(registry, requester, scope)
        if (scopeId != this.scopeId) throw RequestException("The request's scope id does not match its scope")
        val binding = Protocol.binding(registry, requestId, nonce, scopeId, requester, expiresAtNs, Protocol.queryHash(query.mask, query.minAge))
        if (!binding.contentEquals(this.binding)) throw RequestException("The request's binding does not match its fields")
        if (!Protocol.aaChallenge(binding).contentEquals(aaChallenge)) throw RequestException("The request's chip challenge does not match its binding")
    }
}
