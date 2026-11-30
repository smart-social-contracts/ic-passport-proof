package org.smartsocialcontracts.passportproof.core.flow

import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.CscaTree
import org.smartsocialcontracts.passportproof.core.crypto.DocumentCommitments
import org.smartsocialcontracts.passportproof.core.crypto.Packing
import org.smartsocialcontracts.passportproof.core.protocol.CscaEntry
import org.smartsocialcontracts.passportproof.core.protocol.Protocol
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import java.math.BigInteger
import java.security.SecureRandom

/**
 * The inputs of every circuit the registry knows (circuits/bin), built from what the phone has: the chip files, the
 * document opening, the registry's trust anchors and leaves, and the request. A port of the Python reference,
 * `tools/synthetic-passport/synthetic_passport/circuit_inputs.py`; the tests compare its output with the inputs the
 * reference fed the circuits, parameter by parameter and in the same order (circuits/fixtures, and app/core/src/test/vectors
 * for every synthetic profile).
 *
 * Which circuit a document needs is [CircuitSelection]'s decision; a document whose algorithms no circuit covers is
 * refused with a message that names them, before any work is done.
 *
 * [newSalt] draws the two salts of a registration. They must be fresh uniform field elements from a [SecureRandom] (see
 * [DocumentOpening.randomSalt]); only tests give fixed ones. The third salt, the leaf salt, is the opening's.
 */
class NoirWitnessBuilder(private val newSalt: () -> BigInteger) : WitnessBuilder {
    constructor(random: SecureRandom = SecureRandom()) : this({ DocumentOpening.randomSalt(random) })

    override fun registration(chip: ChipData, opening: DocumentOpening, trustAnchors: List<CscaEntry>): List<CircuitCall> = refusing {
        val sod = SodParts.parse(chip.sod)
        val dsc = sod.signer
        val csca = SignatureCheck.findCsca(trustAnchors, dsc)
        val anchor = csca.entry
        val circuits = CircuitSelection.registration(sod, csca, chip.dg15)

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
            .bytes("dsc_signature", cscaSignature(dsc, csca.key))
            .number("salt_1", salt1)
        addCscaKey(dscInputs, csca.key, dsc.signatureAlgorithm)

        val sodInputs = NoirInputs()
            .number("comm_1", DocumentCommitments.comm1(salt1, anchor.country, dsc.tbs))
            .number("salt_1", salt1)
            .number("salt_2", salt2)
            .bytes("dg1", dg1)
            .bytes("sod_signature", sod.signature)
            .bytes("tbs_certificate", tbs)
            .bytes("signed_attributes", signedAttributes)
            .bytes("e_content", eContent)
        addSignerKey(sodInputs, "dsc_pubkey", dsc.key, sod.signatureAlgorithm)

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

        listOf(CircuitCall(circuits.dsc, dscInputs.toJson()), CircuitCall(circuits.sod, sodInputs.toJson()), CircuitCall(circuits.dg, dgInputs.toJson()))
    }

    override fun requestCircuit(chip: ChipData, request: RequestInfo): String = refusing { CircuitSelection.request(chip, request.query.requiresChipAuth) }

    override fun request(chip: ChipData, opening: DocumentOpening, material: RequestMaterial): CircuitCall = refusing {
        val circuitId = requestCircuit(chip, material.request)
        if (circuitId == CircuitSelection.REQUEST_NOAA) return@refusing requestWithoutChip(opening, material)
        val dg15 = checkNotNull(chip.dg15)
        val inputs = openingInputs(opening, material).bytes("dg15", Packing.pad(dg15, DocumentCommitments.DG15_SIZE)).number("dg15_len", dg15.size.toLong())
        val answer = chip.activeAuth as ActiveAuthOutcome.Done
        when (val key = SignerKey.fromDg15(dg15)) {
            is SignerKey.Rsa -> addRsaActiveAuth(inputs, key, answer.response)
            is SignerKey.Ec -> addEcdsaActiveAuth(inputs, key, answer, chip.dg14)
        }
        CircuitCall(circuitId, inputs.toJson())
    }

    override fun requestWithoutChip(opening: DocumentOpening, material: RequestMaterial): CircuitCall =
        CircuitCall(CircuitSelection.REQUEST_NOAA, openingInputs(opening, material).number("dg15_hash", DocumentCommitments.dg15Hash(opening.dg15)).toJson())

    /** What every request circuit takes: the request, and the opening of the document's leaf with its place in the tree. */
    private fun openingInputs(opening: DocumentOpening, material: RequestMaterial): NoirInputs {
        val request = material.request
        val (hi, lo) = Protocol.bindingHalves(request.binding)
        return NoirInputs()
            .number("tree_root", material.treeRoot)
            .number("scope_id", request.scopeId)
            .number("binding_hi", hi)
            .number("binding_lo", lo)
            .number("current_date", material.currentDate.toLong())
            .number("mask", request.query.mask.toLong())
            .number("min_age", request.query.minAge.toLong())
            .number("leaf_salt", opening.salt)
            .bytes("dg1", Packing.pad(opening.dg1, DocumentCommitments.DG1_SIZE))
            .number("private_nullifier", opening.privateNullifier)
            .number("leaf_index", material.leafIndex)
            .numbers("leaf_path", material.hashPath)
    }

    /** What the parts of a SOD say that no circuit covers is a [SodException]: the user is told, as the prover's other refusals are. */
    private fun <T> refusing(build: () -> T): T = try {
        build()
    } catch (e: SodException) {
        throw ProverException(e.message ?: "The document's security file could not be read.", e)
    }

    /** The CSCA's signature over the DSC, in the form of the circuit of that CSCA key. */
    private fun cscaSignature(dsc: DocumentSigner, key: CscaKey): ByteArray = when (key) {
        is CscaKey.Rsa -> SodParts.rsaSignature(dsc.signature, key.size)
        is CscaKey.Ec -> SodParts.ecdsaSignature(dsc.signature, key.curve.order, key.curve.size)
    }

    /** An RSA CSCA key comes without its exponent, which the circuit's id names; a PSS signature also comes with its salt length. */
    private fun addCscaKey(inputs: NoirInputs, key: CscaKey, signature: SignatureAlgorithm) {
        when (key) {
            is CscaKey.Rsa -> {
                inputs.bytes("csca_pubkey", SignerKey.fixed(key.modulus, key.size)).bytes("csca_pubkey_redc_param", redcParam(key.modulus, key.size))
                if (signature.kind == SignatureAlgorithm.Kind.RSA_PSS) inputs.number("pss_salt_len", signature.saltLength.toLong())
            }
            is CscaKey.Ec -> inputs.bytes("csca_pubkey_x", key.x).bytes("csca_pubkey_y", key.y)
        }
    }

    private fun addSignerKey(inputs: NoirInputs, prefix: String, key: SignerKey, signature: SignatureAlgorithm) {
        when (key) {
            is SignerKey.Rsa -> {
                inputs.bytes(prefix, key.modulusBytes()).bytes(prefix + "_redc_param", redcParam(key.modulus, key.size))
                if (signature.kind == SignatureAlgorithm.Kind.RSA_PSS) inputs.number("pss_salt_len", signature.saltLength.toLong())
                inputs.number("exponent", key.exponent)
            }
            is SignerKey.Ec -> inputs.bytes(prefix + "_x", key.x).bytes(prefix + "_y", key.y)
        }
    }

    private fun addRsaActiveAuth(inputs: NoirInputs, key: SignerKey.Rsa, response: ByteArray) {
        // The circuit computes modulo the modulus shifted up to 2048 bits (circuits/lib/aa).
        val shifted = key.modulus.shiftLeft(8 * (AA_KEY_SIZE - key.size))
        inputs
            .bytes("aa_signature", SignerKey.fixed(BigInteger(1, response), AA_KEY_SIZE))
            .bytes("aa_redc_param", redcParam(shifted, AA_KEY_SIZE))
    }

    private fun addEcdsaActiveAuth(inputs: NoirInputs, key: SignerKey.Ec, answer: ActiveAuthOutcome.Done, dg14: ByteArray?) {
        val hashSize = ActiveAuthInfo.ecdsaHashSize(key, answer.challenge, answer.response, dg14)
        val r = BigInteger(1, answer.response.copyOfRange(0, key.size))
        val s = BigInteger(1, answer.response.copyOfRange(key.size, answer.response.size))
        inputs
            .bytes("aa_signature", SodParts.ecdsaSignature(r, s, key.order, key.size))
            .number("aa_hash_size", hashSize.toLong())
    }

    /** The Barrett parameter that noir-bignum takes as a witness: floor(2^(16 * size + 6) / modulus), in size + 1 bytes. */
    private fun redcParam(modulus: BigInteger, size: Int): ByteArray =
        SignerKey.fixed(BigInteger.ONE.shiftLeft(16 * size + REDC_OVERFLOW_BITS).divide(modulus), size + 1)

    companion object {
        /** Width in bytes of the Active Authentication key in `request_aa_rsa`. */
        private const val AA_KEY_SIZE = 256
        private const val REDC_OVERFLOW_BITS = 6
    }
}
