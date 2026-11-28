package org.smartsocialcontracts.passportproof.core.protocol

import org.smartsocialcontracts.passportproof.core.ic.CandidDecoder
import org.smartsocialcontracts.passportproof.core.ic.CandidEncoder
import org.smartsocialcontracts.passportproof.core.ic.CandidType
import org.smartsocialcontracts.passportproof.core.ic.CandidValue
import org.smartsocialcontracts.passportproof.core.ic.IcAgent
import org.smartsocialcontracts.passportproof.core.ic.Principal

/** The registry canister's API (protocol section 8) as the app uses it. */
class RegistryClient(private val agent: IcAgent, val canister: Principal) {
    /**
     * `request_info`, as a replicated call: the subnet answers and the certificate is checked, so a boundary node
     * cannot change who asks or what is asked. Returns null if the registry has no such request.
     */
    fun requestInfo(requestId: Long): RequestInfo? {
        val arg = CandidEncoder.encode(listOf(CandidType.Nat64 to CandidValue.nat(requestId)))
        val reply = CandidDecoder.decode(agent.call(canister, "request_info", arg))
        return RequestInfo.fromCandid(canister, requestId, reply)
    }
}
