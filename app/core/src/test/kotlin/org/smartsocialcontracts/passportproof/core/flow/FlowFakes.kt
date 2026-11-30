package org.smartsocialcontracts.passportproof.core.flow

import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.MerkleTree
import org.smartsocialcontracts.passportproof.core.documents.DocumentStorage
import org.smartsocialcontracts.passportproof.core.documents.FirstVersionDocument
import org.smartsocialcontracts.passportproof.core.crypto.PublicInputs
import org.smartsocialcontracts.passportproof.core.ic.Candid
import org.smartsocialcontracts.passportproof.core.ic.CandidValue
import org.smartsocialcontracts.passportproof.core.ic.Principal
import org.smartsocialcontracts.passportproof.core.ic.hexToBytes
import org.smartsocialcontracts.passportproof.core.ic.toHex
import org.smartsocialcontracts.passportproof.core.protocol.ChipAuth
import org.smartsocialcontracts.passportproof.core.protocol.CscaEntry
import org.smartsocialcontracts.passportproof.core.protocol.FileChunk
import org.smartsocialcontracts.passportproof.core.protocol.LeafInfo
import org.smartsocialcontracts.passportproof.core.protocol.ProofData
import org.smartsocialcontracts.passportproof.core.protocol.Protocol
import org.smartsocialcontracts.passportproof.core.protocol.RegistryApi
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import org.smartsocialcontracts.passportproof.core.protocol.TreeInfo
import org.smartsocialcontracts.passportproof.core.protocol.Verified
import org.smartsocialcontracts.passportproof.core.prover.CircuitSource
import org.smartsocialcontracts.passportproof.core.prover.ProofBytes
import org.smartsocialcontracts.passportproof.core.prover.Prover
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.math.BigInteger

/** An in-memory registry: a document tree and the calls the flow makes, recorded. */
class FakeRegistry(override val canister: Principal = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")) : RegistryApi {
    val leaves = mutableListOf<BigInteger>()
    var staleRoots = false
    val registered = mutableListOf<List<ProofData>>()
    /** The request each registration was made for. */
    val registeredFor = mutableListOf<Long>()
    /** Runs while a registration is being handled: other people register at the same time. */
    var duringRegistration: () -> Unit = {}
    val submitted = mutableListOf<Pair<Long, ProofData>>()
    /** How often the registry was asked or told anything at all. */
    var calls = 0

    override fun requestInfo(requestId: Long): RequestInfo? = null.also { calls++ }

    override fun documentTree(): TreeInfo {
        calls++
        val root = MerkleTree.root(leaves, MerkleTree.DOCUMENT_TREE_DEPTH)
        return TreeInfo(leaves.size.toLong(), Protocol.u256be(root), if (staleRoots) emptyList() else listOf(Protocol.u256be(root)))
    }

    override fun leaves(from: Long, limit: Int): List<ByteArray> =
        leaves.drop(from.toInt()).take(limit).map(Protocol::u256be).also { calls++ }

    override fun cscaEntries(from: Long, limit: Int): List<CscaEntry> = emptyList<CscaEntry>().also { calls++ }

    override fun registerDocument(requestId: Long, proofs: List<ProofData>): LeafInfo {
        calls++
        registered.add(proofs)
        registeredFor.add(requestId)
        leaves.add(PublicInputs.parse(proofs.last().circuitId, proofs.last().publicInputs).getValue("leaf"))
        duringRegistration()
        return LeafInfo(leaves.size - 1L, ByteArray(32))
    }

    override fun submitProof(requestId: Long, proof: ProofData): Verified {
        calls++
        submitted.add(requestId to proof)
        return Verified(requestId, ByteArray(32), "UTO", 18, true, ChipAuth.AA_FRESH, 1L, "production")
    }

    /** This registry holds no files. */
    override fun fileChunk(fileId: String, chunk: Int): FileChunk = FileChunk(404, ByteArray(0)).also { calls++ }
}

/** A prover that echoes: the "inputs" it is given are the public inputs it reports, as hex. */
class FakeProver(private val bbVersion: String = "bb 5.2.1", private val tamper: (ByteArray) -> ByteArray = { it }) : Prover {
    val proved = mutableListOf<String>()
    override fun version() = bbVersion
    override fun prove(circuitJson: ByteArray, inputsJson: String): ProofBytes {
        proved.add(String(circuitJson))
        return ProofBytes("proof of ${String(circuitJson)}".toByteArray(), tamper(inputsJson.hexToBytes()))
    }
    override fun verificationKey(circuitJson: ByteArray) = ByteArray(0)
}

val fakeCircuits = CircuitSource { it.toByteArray() }

/**
 * A witness builder whose "inputs" are just the public inputs of the circuit, so [FakeProver] can echo them. It can
 * be told to build a request proof for a different binding, to test that the flow notices.
 */
class FakeWitnessBuilder(private val wrongBinding: Boolean = false) : WitnessBuilder {
    override fun registration(chip: ChipData, opening: DocumentOpening, trustAnchors: List<CscaEntry>): List<CircuitCall> {
        fun pack(id: String, a: BigInteger, b: BigInteger) = PublicInputs.pack(id, mapOf(PublicInputs.layout(id)[0] to a, PublicInputs.layout(id)[1] to b)).toHex()
        val one = BigInteger.ONE
        return listOf(
            CircuitCall("reg_dsc_rsa2048_sha256", pack("reg_dsc_rsa2048_sha256", BigInteger.TEN, one)),
            CircuitCall("reg_sod_rsa2048_sha256", pack("reg_sod_rsa2048_sha256", one, BigInteger.TWO)),
            CircuitCall("reg_dg_sha256", pack("reg_dg_sha256", BigInteger.TWO, opening.leaf)),
        )
    }

    override fun requestCircuit(chip: ChipData, request: RequestInfo) = CircuitSelection.request(chip, request.query.requiresChipAuth)

    override fun request(chip: ChipData, opening: DocumentOpening, material: RequestMaterial): CircuitCall = request(requestCircuit(chip, material.request), material)

    override fun requestWithoutChip(opening: DocumentOpening, material: RequestMaterial): CircuitCall = request(CircuitSelection.REQUEST_NOAA, material)

    private fun request(id: String, material: RequestMaterial): CircuitCall {
        val request = material.request
        val (hi, lo) = Protocol.bindingHalves(request.binding)
        val values = mapOf(
            "tree_root" to material.treeRoot,
            "scope_id" to request.scopeId,
            "binding_hi" to if (wrongBinding) hi.add(BigInteger.ONE) else hi,
            "binding_lo" to lo,
            "current_date" to BigInteger.valueOf(material.currentDate.toLong()),
            "mask" to BigInteger.valueOf(request.query.mask.toLong()),
            "min_age" to BigInteger.valueOf(request.query.minAge.toLong()),
            "nullifier" to BigInteger.valueOf(99),
            "nationality" to BigInteger(1, "UTO".toByteArray()),
            "chip_auth" to BigInteger.valueOf(if (id == CircuitSelection.REQUEST_NOAA) 0 else PublicInputs.CHIP_AUTH_AA_FRESH.toLong()),
        )
        return CircuitCall(id, PublicInputs.pack(id, values).toHex())
    }
}

/** Remembered documents kept in memory, as the phone keeps them in encrypted files. */
class MemoryDocumentStorage : DocumentStorage {
    val records = sortedMapOf<String, ByteArray>()
    override fun ids() = records.keys.toList()
    override fun read(id: String) = records[id]
    override fun write(id: String, record: ByteArray) { records[id] = record }
    override fun delete(id: String) { records.remove(id) }
    override fun deleteAll() = records.clear()
}

/** What version 0.1.0-rc.1 left on the phone, if anything: [kept] is the sealed file's content, as that version wrote it. */
class MemoryFirstVersion(var kept: ByteArray? = null) : FirstVersionDocument {
    override fun exists() = kept != null

    override fun read(): DocumentOpening? = try {
        DocumentOpening.decode(kept!!)
    } catch (e: IllegalArgumentException) {
        null
    }

    override fun delete() { kept = null }
}

/**
 * The bytes version 0.1.0-rc.1 kept of its one remembered document, written here as that version wrote them: a version
 * byte, the salt and the private nullifier in 32 bytes each, then DG1 and DG15 with their lengths. The app only reads
 * this form now ([DocumentOpening.decode]); the tests write it to show that it still can.
 */
fun DocumentOpening.asKeptByTheFirstVersion(): ByteArray {
    val out = ByteArrayOutputStream()
    DataOutputStream(out).apply {
        writeByte(1)
        write(Protocol.u256be(salt))
        write(Protocol.u256be(privateNullifier))
        writeShort(dg1.size); write(dg1)
        writeShort(dg15?.size ?: 0); dg15?.let { write(it) }
    }
    return out.toByteArray()
}

/** A consistent request, as the registry would answer `request_info`. */
object TestRequests {
    private val registry = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")
    private val requester = Principal.fromText("rrkah-fqaaa-aaaaa-aaaaq-cai")
    val expiresNs = 1_900_000_000_000_000_000L

    /** The fields of a consistent `request_info` record, by name. */
    fun fields(mask: Int = 3, minAge: Int = 18, requestId: Long = 7): Map<String, CandidValue> {
        val nonce = ByteArray(32) { (it * 3).toByte() }
        val scopeId = Protocol.scopeId(registry, requester, "members")
        val binding = Protocol.binding(registry, requestId, nonce, scopeId, requester, expiresNs, Protocol.queryHash(mask, minAge))
        return mapOf(
            "requester" to CandidValue.Principal(requester),
            "scope" to CandidValue.Text("members"),
            "mask" to CandidValue.nat(mask.toLong()),
            "min_age" to CandidValue.nat(minAge.toLong()),
            "expires_at_ns" to CandidValue.nat(expiresNs),
            "nonce" to CandidValue.Blob(nonce),
            "scope_id" to CandidValue.Blob(Protocol.u256be(scopeId)),
            "binding" to CandidValue.Blob(binding),
            "aa_challenge" to CandidValue.Blob(Protocol.aaChallenge(binding)),
            "status" to CandidValue.Variant(Candid.idHash("Open"), CandidValue.Null),
            "environment" to CandidValue.Text("production"),
        )
    }

    fun build(mask: Int = 3, minAge: Int = 18, requestId: Long = 7): RequestInfo {
        val record = CandidValue.Record(fields(mask, minAge, requestId).mapKeys { Candid.idHash(it.key) })
        return RequestInfo.fromCandid(registry, requestId, listOf(CandidValue.Opt(record)))!!
    }
}
