package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.CscaTree
import org.smartsocialcontracts.passportproof.core.crypto.DocumentCommitments
import org.smartsocialcontracts.passportproof.core.crypto.Packing
import org.smartsocialcontracts.passportproof.core.protocol.CscaEntry
import org.smartsocialcontracts.passportproof.core.protocol.Protocol
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import java.math.BigInteger
import java.security.SecureRandom

/**
 * The inputs of every circuit the registry knows (circuits/bin), built from what the phone has: the chip files, the
 * document opening, the registry's trust anchors and leaves, and the request. A port of the Python reference,
 * `tools/synthetic-passport/synthetic_passport/circuit_inputs.py`; the tests compare its output with the inputs the
 * reference fed the circuits, parameter by parameter and in the same order (circuits/fixtures).
 *
 * Circuits that exist: `reg_dsc_rsa4096_sha256`, `reg_dsc_p384_sha384`, `reg_sod_rsa2048_sha256`, `reg_sod_p256_sha256`,
 * `reg_dg_sha256`, `request_noaa` and `request_aa_rsa`. A document that needs another one is refused with a message that
 * names it, before any work is done.
 *
 * [newSalt] draws the two salts of a registration. They must be fresh uniform field elements from a [SecureRandom] (see
 * [DocumentOpening.randomSalt]); only tests give fixed ones. The third salt, the leaf salt, is the opening's.
 */
class NoirWitnessBuilder(private val newSalt: () -> BigInteger) : WitnessBuilder {
    constructor(random: SecureRandom = SecureRandom()) : this({ DocumentOpening.randomSalt(random) })

    override fun registration(chip: ChipData, opening: DocumentOpening, trustAnchors: List<CscaEntry>): List<CircuitCall> {
        val sod = parseSod(chip)
        val dsc = sod.signer
        val match = findCsca(trustAnchors, dsc)
        val anchor = match.entry
        val cscaKey = match.key
        val dscId = "reg_dsc_${algorithmOf(match)}_${dsc.signatureHash}"
        val sodId = "reg_sod_${dsc.key.algorithm}_${sod.digestAlgorithm}"
        val dgId = "reg_dg_${sod.digestAlgorithm}"
        for (id in listOf(dscId, sodId, dgId)) requireSupported(id)

        val salt1 = newSalt()
        val salt2 = newSalt()
        val dg1 = Packing.pad(chip.dg1, DocumentCommitments.DG1_SIZE)
        val tbs = Packing.pad(dsc.tbs, DocumentCommitments.TBS_CERTIFICATE_SIZE)
        val signedAttributes = Packing.pad(sod.signedAttributes, DocumentCommitments.SIGNED_ATTRIBUTES_SIZE)
        val eContent = Packing.pad(sod.eContent, DocumentCommitments.E_CONTENT_SIZE)
        val dg15 = chip.dg15 ?: ByteArray(0)

        val leaves = trustAnchors.map { BigInteger(1, it.leaf) }
        val dscInputs = NoirInputs()
            .number("csca_root", CscaTree.root(leaves))
            .number("csca_index", anchor.index)
            .numbers("csca_path", CscaTree.path(leaves, anchor.index.toInt()))
            .text("country", anchor.country)
            .number("csca_expiry", anchor.notAfter)
            .number("csca_fingerprint", BigInteger(1, anchor.fingerprint))
            .bytes("tbs_certificate", tbs)
            .bytes("dsc_signature", cscaSignature(dsc, cscaKey))
        dscInputs.number("salt_1", salt1)
        addCscaKey(dscInputs, match)

        val sodInputs = NoirInputs()
            .number("comm_1", DocumentCommitments.comm1(salt1, anchor.country, dsc.tbs))
            .number("salt_1", salt1)
            .number("salt_2", salt2)
            .bytes("dg1", dg1)
            .bytes("sod_signature", sod.signature)
            .bytes("tbs_certificate", tbs)
            .bytes("signed_attributes", signedAttributes)
            .bytes("e_content", eContent)
        addSignerKey(sodInputs, "dsc_pubkey", dsc.key)

        val dgInputs = NoirInputs()
            .number("comm_2", DocumentCommitments.comm2(salt2, anchor.country, sod.signedAttributes, chip.dg1, sod.eContent, opening.privateNullifier))
            .number("salt_2", salt2)
            .bytes("dg1", dg1)
            .bytes("signed_attributes", signedAttributes)
            .bytes("e_content", eContent)
            .number("private_nullifier", opening.privateNullifier)
            .bytes("dg15", Packing.pad(dg15, DocumentCommitments.DG15_SIZE))
            .number("dg15_len", dg15.size.toLong())
            .number("leaf_salt", opening.salt)

        return listOf(CircuitCall(dscId, dscInputs.toJson()), CircuitCall(sodId, sodInputs.toJson()), CircuitCall(dgId, dgInputs.toJson()))
    }

    override fun request(chip: ChipData, opening: DocumentOpening, material: RequestMaterial): CircuitCall {
        val circuitId = RequestCircuits.forChip(chip)
        requireSupported(circuitId)
        val request = material.request
        val (hi, lo) = Protocol.bindingHalves(request.binding)
        val inputs = NoirInputs()
            .number("tree_root", material.treeRoot)
            .number("scope_id", request.scopeId)
            .number("binding_hi", hi)
            .number("binding_lo", lo)
            .number("current_date", material.currentDate.toLong())
            .number("mask", request.query.mask.toLong())
            .number("min_age", request.query.minAge.toLong())
            .number("leaf_salt", opening.salt)
            .bytes("dg1", Packing.pad(chip.dg1, DocumentCommitments.DG1_SIZE))
            .number("private_nullifier", opening.privateNullifier)
            .number("leaf_index", material.leafIndex)
            .numbers("leaf_path", material.hashPath)
        if (circuitId == "request_noaa") {
            inputs.number("dg15_hash", DocumentCommitments.dg15Hash(chip.dg15))
        } else {
            val answer = chip.activeAuth as ActiveAuthOutcome.Done
            val dg15 = checkNotNull(chip.dg15)
            val key = SignerKey.fromDg15(dg15) as SignerKey.Rsa
            if (key.size > AA_KEY_SIZE) throw ProverException("This document's chip key is longer than the circuit takes")
            // The circuit computes modulo the modulus shifted up to 2048 bits (circuits/lib/aa).
            val shifted = key.modulus.shiftLeft(8 * (AA_KEY_SIZE - key.size))
            inputs
                .bytes("dg15", Packing.pad(dg15, DocumentCommitments.DG15_SIZE))
                .number("dg15_len", dg15.size.toLong())
                .bytes("aa_signature", SignerKey.fixed(BigInteger(1, answer.response), AA_KEY_SIZE))
                .bytes("aa_redc_param", redcParam(shifted, AA_KEY_SIZE))
        }
        return CircuitCall(circuitId, inputs.toJson())
    }

    private fun parseSod(chip: ChipData): SodParts = try {
        SodParts.parse(chip.sod)
    } catch (e: SodException) {
        throw ProverException("The document's security file could not be read: ${e.message}", e)
    }

    /** The registry's entry whose key signed the document signer certificate. [rsaExponent] is the one that verified it. */
    private class CscaMatch(val entry: CscaEntry, val key: CscaKey, val rsaExponent: BigInteger?)

    private fun findCsca(entries: List<CscaEntry>, dsc: DocumentSigner): CscaMatch {
        entries.forEachIndexed { i, e -> if (e.index != i.toLong()) throw ProverException("The registry's trust anchors are not in order") }
        for (entry in entries) {
            val key = CscaKey.of(entry.publicKey) ?: continue
            if (key is CscaKey.Rsa) {
                val exponent = if (dsc.signatureKind == "rsa") SignatureCheck.rsaExponent(key, dsc.tbs, dsc.signature, dsc.signatureHash) else null
                if (exponent != null) return CscaMatch(entry, key, exponent)
            } else if (SignatureCheck.verifiesBy(key, dsc.tbs, dsc.signature, dsc.signatureKind, dsc.signatureHash)) {
                return CscaMatch(entry, key, null)
            }
        }
        throw ProverException("The registry does not list the certificate authority of this document, so it cannot be registered yet.")
    }

    /**
     * The CSCA key as the circuit ids name it. A circuit for an RSA key computes with one public exponent, which is not
     * an input: 65537, or 3 for the circuits named `_e3`.
     */
    private fun algorithmOf(match: CscaMatch) = when (val key = match.key) {
        is CscaKey.Rsa -> "rsa${(key.modulus.bitLength() + 7) / 8 * 8}" + if (match.rsaExponent == EXPONENT_3) "_e3" else ""
        is CscaKey.Ec -> if (key.curve == "secp256r1") "p256" else "p384"
    }

    private fun requireSupported(circuitId: String) {
        if (circuitId !in SUPPORTED) {
            throw ProverException("This document needs the circuit '$circuitId', which this version does not have. Supported: ${SUPPORTED.joinToString(", ")}.")
        }
    }

    /** The CSCA's signature over the DSC, in the form of the circuit of that CSCA key. */
    private fun cscaSignature(dsc: DocumentSigner, key: CscaKey): ByteArray = when (key) {
        is CscaKey.Rsa -> SodParts.rsaSignature(dsc.signature, SignerKey.Rsa(key.modulus, BigInteger.ZERO))
        is CscaKey.Ec -> {
            val order = ECNamedCurveTable.getByName(key.curve).n
            SodParts.ecdsaSignature(dsc.signature, order, key.x.size)
        }
    }

    private fun addCscaKey(inputs: NoirInputs, match: CscaMatch) {
        when (val key = match.key) {
            is CscaKey.Rsa -> {
                val size = (key.modulus.bitLength() + 7) / 8
                inputs.bytes("csca_pubkey", SignerKey.fixed(key.modulus, size))
                    .bytes("csca_pubkey_redc_param", redcParam(key.modulus, size))
            }
            is CscaKey.Ec -> inputs.bytes("csca_pubkey_x", key.x).bytes("csca_pubkey_y", key.y)
        }
    }

    private fun addSignerKey(inputs: NoirInputs, prefix: String, key: SignerKey) {
        when (key) {
            is SignerKey.Rsa -> inputs.bytes(prefix, key.modulusBytes()).bytes(prefix + "_redc_param", redcParam(key.modulus, key.size)).number("exponent", key.exponent)
            is SignerKey.Ec -> inputs.bytes(prefix + "_x", key.x).bytes(prefix + "_y", key.y)
        }
    }

    /** The Barrett parameter that noir-bignum takes as a witness: floor(2^(16 * size + 6) / modulus), in size + 1 bytes. */
    private fun redcParam(modulus: BigInteger, size: Int): ByteArray =
        SignerKey.fixed(BigInteger.ONE.shiftLeft(16 * size + REDC_OVERFLOW_BITS).divide(modulus), size + 1)

    companion object {
        /** Width in bytes of the Active Authentication key in `request_aa_rsa`. */
        const val AA_KEY_SIZE = 256
        private const val REDC_OVERFLOW_BITS = 6
        private val EXPONENT_3 = BigInteger.valueOf(3)

        val SUPPORTED = setOf(
            "reg_dsc_rsa4096_sha256", "reg_dsc_p384_sha384", "reg_sod_rsa2048_sha256", "reg_sod_p256_sha256", "reg_dg_sha256",
            "request_noaa", "request_aa_rsa",
        )
    }
}
