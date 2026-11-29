package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.cms.ContentInfo
import org.bouncycastle.asn1.cms.SignedData
import org.bouncycastle.asn1.cms.SignerInfo
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X9ECParameters
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import java.math.BigInteger

/**
 * What a developer needs to know about a document this app cannot prove, for the user to copy and send: the algorithms
 * the document uses, by name and object identifier, the sizes of its keys, and the app's version. **Nothing else.** It
 * never reads DG1 and never quotes a certificate's names, dates or serial number, a key's value or a signature, so it
 * says nothing about the holder: every document of the same issuer and period gives the same text. `TechnicalDetailsTest`
 * holds it to that.
 */
object TechnicalDetails {
    private const val RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
    private const val RSASSA_PSS = "1.2.840.113549.1.1.10"
    private const val EC_PUBLIC_KEY = "1.2.840.10045.2.1"
    private val COMMON_EXPONENTS = setOf(BigInteger.valueOf(3), BigInteger.valueOf(65537))

    private val names = mapOf(
        "1.3.14.3.2.26" to "SHA-1", "2.16.840.1.101.3.4.2.4" to "SHA-224", "2.16.840.1.101.3.4.2.1" to "SHA-256",
        "2.16.840.1.101.3.4.2.2" to "SHA-384", "2.16.840.1.101.3.4.2.3" to "SHA-512",
        RSA_ENCRYPTION to "RSA", RSASSA_PSS to "RSASSA-PSS", EC_PUBLIC_KEY to "EC",
        "1.2.840.113549.1.1.5" to "RSA with SHA-1", "1.2.840.113549.1.1.14" to "RSA with SHA-224", "1.2.840.113549.1.1.11" to "RSA with SHA-256",
        "1.2.840.113549.1.1.12" to "RSA with SHA-384", "1.2.840.113549.1.1.13" to "RSA with SHA-512",
        "1.2.840.10045.4.1" to "ECDSA with SHA-1", "1.2.840.10045.4.3.1" to "ECDSA with SHA-224", "1.2.840.10045.4.3.2" to "ECDSA with SHA-256",
        "1.2.840.10045.4.3.3" to "ECDSA with SHA-384", "1.2.840.10045.4.3.4" to "ECDSA with SHA-512",
    )

    fun of(chip: ChipData, appVersion: String): String =
        (listOf("app version: $appVersion") + securityFile(chip.sod) + chipKey(chip.dg15) + chipKeySettings(chip.dg14)).joinToString("\n")

    private fun securityFile(sod: ByteArray): List<String> = readable("security file") {
        val signedData = SignedData.getInstance(ContentInfo.getInstance(ASN1InputStream(Der.unwrap(sod, 0x77)).readObject()).content)
        val info = SignerInfo.getInstance(signedData.signerInfos.getObjectAt(0))
        val certificate = Certificate.getInstance(signedData.certificates.getObjectAt(0))
        val securityObject = ASN1Sequence.getInstance((signedData.encapContentInfo.content as ASN1OctetString).octets)
        listOf(
            "data group hash: " + algorithm(AlgorithmIdentifier.getInstance(securityObject.getObjectAt(1))),
            "signed attributes hash: " + algorithm(info.digestAlgorithm),
            "document signature: " + algorithm(info.digestEncryptionAlgorithm),
            "document signer key: " + key(certificate.subjectPublicKeyInfo),
            "certificate signature: " + algorithm(certificate.signatureAlgorithm),
        )
    }

    private fun chipKey(dg15: ByteArray?): List<String> =
        if (dg15 == null) listOf("chip key: none") else readable("chip key") { listOf("chip key: " + key(SubjectPublicKeyInfo.getInstance(Der.unwrap(dg15, 0x6F)))) }

    /** DG14 lists what the chip can do as object identifiers (SecurityInfos); only those are quoted. */
    private fun chipKeySettings(dg14: ByteArray?): List<String> {
        if (dg14 == null) return emptyList()
        return readable("chip settings") {
            val identifiers = ASN1Set.getInstance(Der.unwrap(dg14, 0x6E)).flatMap { info ->
                ASN1Sequence.getInstance(info).filterIsInstance<ASN1ObjectIdentifier>().map { it.id }
            }
            listOf("chip settings: " + identifiers.joinToString(", "))
        }
    }

    private fun algorithm(identifier: AlgorithmIdentifier): String {
        val oid = identifier.algorithm.id
        if (oid != RSASSA_PSS) return named(oid)
        val parameters = RSASSAPSSparams.getInstance(identifier.parameters ?: DERSequence())
        val mask = AlgorithmIdentifier.getInstance(parameters.maskGenAlgorithm.parameters).algorithm.id
        return "${named(oid)}, hash ${named(parameters.hashAlgorithm.algorithm.id)}, mask hash ${named(mask)}, salt ${parameters.saltLength} bytes"
    }

    private fun key(spki: SubjectPublicKeyInfo): String = when (val oid = spki.algorithm.algorithm.id) {
        RSA_ENCRYPTION, RSASSA_PSS -> RSAPublicKey.getInstance(spki.parsePublicKey()).let { "${named(oid)}, ${it.modulus.bitLength()} bits, exponent ${exponent(it.publicExponent)}" }
        EC_PUBLIC_KEY -> "${named(oid)}, " + curve(spki)
        else -> named(oid)
    }

    /** The two exponents nearly every key has are named. Any other one is part of what makes a key that key, so it is only said to be another. */
    private fun exponent(value: BigInteger) = if (value in COMMON_EXPONENTS) value.toString() else "other"

    private fun curve(spki: SubjectPublicKeyInfo): String = when (val parameters = spki.algorithm.parameters?.toASN1Primitive()) {
        is ASN1ObjectIdentifier -> "curve " + listOfNotNull(ECNamedCurveTable.getName(parameters), "(${parameters.id})").joinToString(" ")
        is ASN1Sequence -> X9ECParameters.getInstance(parameters).let { spelled ->
            "curve spelled out, ${spelled.curve.fieldSize} bits" + (Curves.spelledOutAs(spelled)?.let { " (${it.title})" } ?: "")
        }
        else -> "curve not named"
    }

    private fun named(oid: String) = names[oid]?.let { "$it ($oid)" } ?: oid

    /** A part that cannot be parsed is reported as such, by its own name only: no bytes of it are quoted. */
    private fun readable(what: String, read: () -> List<String>): List<String> = try {
        read()
    } catch (e: Exception) {
        // Whatever is wrong with the file (its framing, its ASN.1, a missing part), the answer is the same.
        listOf("$what: not readable")
    }
}
