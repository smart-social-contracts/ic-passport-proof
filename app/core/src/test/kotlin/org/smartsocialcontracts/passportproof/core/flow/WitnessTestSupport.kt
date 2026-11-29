package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.junit.Assert.assertEquals
import org.smartsocialcontracts.passportproof.core.chip.AccessMethod
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.CscaTree
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import org.smartsocialcontracts.passportproof.core.ic.Principal
import org.smartsocialcontracts.passportproof.core.ic.hexToBytes
import org.smartsocialcontracts.passportproof.core.protocol.CscaEntry
import org.smartsocialcontracts.passportproof.core.protocol.Protocol
import org.smartsocialcontracts.passportproof.core.protocol.Query
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import java.io.File
import java.math.BigInteger
import java.security.MessageDigest

/**
 * What the tests of the witness builder share: the synthetic documents as a chip returns them, the registry that trusts
 * their CSCAs, requests made from the reference's specs, and the reference's `Prover.toml` as the JSON the app writes.
 */
object WitnessTestSupport {
    val root = File(requireNotNull(System.getProperty("repo.root")))

    private fun documentFile(profile: String, name: String) = File(root, "tools/synthetic-passport/documents/$profile/$name").takeIf { it.isFile }?.readBytes()

    /** The chip files of a synthetic document. [aaResponse] is what the chip answered to INTERNAL AUTHENTICATE, if it did. */
    fun chip(profile: String, aaResponse: ByteArray? = null, challenge: ByteArray = ByteArray(8)): ChipData {
        val dg15 = documentFile(profile, "EF.DG15.bin")
        val outcome = when {
            dg15 == null -> ActiveAuthOutcome.NotSupported
            aaResponse == null -> ActiveAuthOutcome.Skipped
            else -> ActiveAuthOutcome.Done(challenge, aaResponse)
        }
        return ChipData(
            documentFile(profile, "EF.COM.bin")!!, documentFile(profile, "EF.SOD.bin")!!, documentFile(profile, "EF.DG1.bin")!!, dg15,
            AccessMethod.PACE, outcome, documentFile(profile, "EF.DG14.bin"),
        )
    }

    val vectors = File(root, "app/core/src/test/vectors/witness")

    fun manifest(profile: String) = MiniJson.parse(File(vectors, "$profile.json").readText()) as Map<*, *>

    /** The chip of a synthetic document with the answer it gave to the first request of the vectors, if the document has Active Authentication. */
    fun answeredChip(profile: String): ChipData {
        val first = (manifest(profile)["requests"] as List<*>).first() as Map<*, *>
        val challenge = ((first["request"] as Map<*, *>)["aa_challenge"] as String).hexToBytes()
        return chip(profile, (first["aa_response"] as String?)?.hexToBytes(), challenge)
    }

    /** The registry's entries for these CSCA certificates, in the order a registry appends them: by the hash of the certificate. */
    fun trustAnchors(profiles: List<String>): List<CscaEntry> {
        val certificates = profiles.map { documentFile(it, "csca.der")!! }
        return certificates.sortedBy { hex(MessageDigest.getInstance("SHA-256").digest(it)) }.mapIndexed { index, der -> trustAnchor(index.toLong(), der) }
    }

    /** What the registry stores of a CSCA: its key as the circuits hold it (an RSA modulus, or X || Y), found without the app's own key reader. */
    private fun trustAnchor(index: Long, der: ByteArray): CscaEntry {
        val certificate = Certificate.getInstance(der)
        val info = certificate.subjectPublicKeyInfo
        val key = if (info.algorithm.algorithm.id == "1.2.840.10045.2.1") {
            info.publicKeyData.bytes.copyOfRange(1, info.publicKeyData.bytes.size)
        } else {
            val modulus = RSAPublicKey.getInstance(info.parsePublicKey()).modulus
            SignerKey.fixed(modulus, (modulus.bitLength() + 7) / 8)
        }
        val fingerprint = CscaTree.fingerprint(der)
        val notAfter = certificate.endDate.date.time / 1000
        val leaf = CscaTree.leaf("UTO", key, notAfter, fingerprint)
        return CscaEntry(index, SignerKey.fixed(leaf, 32), "UTO", notAfter, SignerKey.fixed(fingerprint, 32), key)
    }

    /** An EC key with the curve [parameters] (an object identifier, or explicit parameters) and the uncompressed [point]. */
    fun ecKey(parameters: ASN1Encodable, point: ByteArray) = SubjectPublicKeyInfo(AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, parameters), point)

    /** A file as the chip holds it: a tag, a DER length and the content. */
    fun tlv(tag: Int, content: ByteArray): ByteArray {
        val length = when {
            content.size < 0x80 -> byteArrayOf(content.size.toByte())
            content.size < 0x100 -> byteArrayOf(0x81.toByte(), content.size.toByte())
            else -> byteArrayOf(0x82.toByte(), (content.size shr 8).toByte(), content.size.toByte())
        }
        return byteArrayOf(tag.toByte()) + length + content
    }

    /** A DG14 with one ActiveAuthenticationInfo that names the signature algorithm [oid], or none if [oid] is null. */
    fun dg14(oid: String?): ByteArray {
        val info = listOfNotNull<ASN1Encodable>(ASN1ObjectIdentifier("2.23.136.1.1.5"), ASN1Integer(1), oid?.let { ASN1ObjectIdentifier(it) })
        return tlv(0x6E, DERSet(DERSequence(info.toTypedArray())).encoded)
    }

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    /** A `Prover.toml` of the reference as the JSON the app writes: parameters in file order, values as the app formats them. */
    fun expectedJson(toml: File): String {
        val out = StringBuilder("{")
        for (line in toml.readLines().filter { it.isNotBlank() }) {
            val (name, value) = line.split(" = ", limit = 2)
            if (out.length > 1) out.append(',')
            out.append('"').append(name).append("\":").append(value.replace(", ", ","))
        }
        return out.append('}').toString()
    }

    fun salt(toml: File, name: String): BigInteger =
        BigInteger(toml.readLines().first { it.startsWith("$name = ") }.substringAfter(" = ").trim('"'))

    /** The request of a manifest, rebuilt from its fields as the app does, and checked against the binding the reference computed. */
    fun requestInfo(spec: Map<*, *>): RequestInfo {
        val registry = Principal((spec["registry"] as String).hexToBytes())
        val requester = Principal((spec["requester"] as String).hexToBytes())
        val query = Query((spec["mask"] as String).toInt(), (spec["min_age"] as String).toInt())
        val scopeId = Protocol.scopeId(registry, requester, spec["scope"] as String)
        val nonce = (spec["nonce"] as String).hexToBytes()
        val expires = (spec["expires_at_ns"] as String).toLong()
        val requestId = (spec["request_id"] as String).toLong()
        val binding = Protocol.binding(registry, requestId, nonce, scopeId, requester, expires, Protocol.queryHash(query.mask, query.minAge))
        assertEquals(spec["binding"], hex(binding))
        return RequestInfo(registry, requestId, requester, spec["scope"] as String, query, expires, nonce, scopeId, binding, Protocol.aaChallenge(binding), "Open", "test")
    }
}
