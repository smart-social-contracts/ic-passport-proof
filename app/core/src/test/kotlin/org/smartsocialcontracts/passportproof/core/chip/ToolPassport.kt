package org.smartsocialcontracts.passportproof.core.chip

import org.jmrtd.lds.icao.DG15File
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey
import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.security.MessageDigest
import java.security.interfaces.RSAPublicKey

/**
 * A document of tools/synthetic-passport, made by an independent implementation (Python, hand-written DER and
 * signatures): the chip files, the access key and, for the RSA profile, the Active Authentication key. Nothing in it is
 * real. The tests use these documents so that the app is checked against files it did not produce itself.
 */
class ToolPassport private constructor(directory: String) {
    private val dir = File(requireNotNull(System.getProperty("repo.root")), "tools/synthetic-passport/$directory")
    private val json = MiniJson.parse(File(dir, "passport.json").readText()) as Map<*, *>

    private fun file(name: String) = File(dir, name).takeIf { it.isFile }?.readBytes()

    val com = file("EF.COM.bin")!!
    val sod = file("EF.SOD.bin")!!
    val dg1 = file("EF.DG1.bin")!!
    val dg15: ByteArray? = file("EF.DG15.bin")
    val dg2 = file("EF.DG2.bin")!!

    val key: MrzKey = (json["access_key"] as Map<*, *>).let {
        MrzKey.fromFields(it["document_number"] as String, it["date_of_birth"] as String, it["date_of_expiry"] as String)
    }
    val documentNumber get() = key.documentNumber
    val birthDate get() = key.birthDate
    val expiryDate get() = key.expiryDate

    val aaPublic: RSAPublicKey? = dg15?.let { DG15File(ByteArrayInputStream(it)).publicKey as RSAPublicKey }

    private val aaPrivate: Pair<BigInteger, BigInteger>? = (json["active_authentication"] as? Map<*, *>)?.get("private_key")?.let {
        it as Map<*, *>
        BigInteger((it["n"] as String).removePrefix("0x"), 16) to BigInteger((it["d"] as String).removePrefix("0x"), 16)
    }

    /**
     * What the chip answers to INTERNAL AUTHENTICATE: ICAO's formula F = 6A || M1 || SHA-1(M1 || challenge) || BC, signed
     * with the document's private key. With [smallerOfTwo] the answer is min(F^d, n - F^d) as ISO 9796-2 prescribes; the
     * tool itself answers F^d, so both forms must verify.
     */
    fun aaResponse(challenge: ByteArray, smallerOfTwo: Boolean = false): ByteArray {
        val (n, d) = checkNotNull(aaPrivate) { "This document has no Active Authentication" }
        val length = n.bitLength() / 8
        val m1 = ByteArray(length - 22) { (it * 7).toByte() }
        val f = byteArrayOf(0x6A) + m1 + MessageDigest.getInstance("SHA-1").digest(m1 + challenge) + byteArrayOf(0xBC.toByte())
        var s = BigInteger(1, f).modPow(d, n)
        if (smallerOfTwo && n.subtract(s) < s) s = n.subtract(s)
        val raw = s.toByteArray().dropWhile { it.toInt() == 0 }.toByteArray()
        return ByteArray(length - raw.size) + raw
    }

    companion object {
        /** RSA-4096 CSCA, RSA-2048 document signer, DG1, DG2, DG15; Active Authentication with RSA-1024 and SHA-1. */
        fun rsaAa() = ToolPassport("documents/rsa_aa")

        /** ECDSA P-384 CSCA, ECDSA P-256 document signer, DG1, DG2; no DG15, so no Active Authentication. */
        fun noAa() = ToolPassport("documents/ecdsa_noaa")

        /**
         * One of the documents whose DG2 holds a made-up face picture (tools/synthetic-passport/documents-photo): `rsa_aa_jpeg`,
         * `rsa_aa_jp2`, `ecdsa_noaa_j2k` or `ecdsa_noaa_grey`. Otherwise those of rsaAa and noAa.
         */
        fun withPhoto(name: String) = ToolPassport("documents-photo/$name")
    }
}

/** Replays a [ToolPassport] as a chip: the same files every time, an AA answer for whatever challenge comes. */
class ReplayChipReader(private val passport: ToolPassport, private val flipAaBit: Boolean = false) : ChipReader {
    val challenges = mutableListOf<ByteArray?>()

    override fun read(key: MrzKey, aaChallenge: ByteArray?, withPhoto: Boolean, onEvent: (ChipEvent) -> Unit): ChipData {
        challenges.add(aaChallenge)
        if (key.documentNumber != passport.documentNumber || key.birthDate != passport.birthDate || key.expiryDate != passport.expiryDate) {
            throw ChipException(ChipFailure.ACCESS_DENIED, "wrong key")
        }
        val outcome = when {
            passport.dg15 == null -> ActiveAuthOutcome.NotSupported
            aaChallenge == null -> ActiveAuthOutcome.Skipped
            else -> {
                val answer = passport.aaResponse(aaChallenge, smallerOfTwo = true)
                if (flipAaBit) answer[answer.size - 1] = (answer[answer.size - 1].toInt() xor 1).toByte()
                ActiveAuthOutcome.Done(aaChallenge, answer)
            }
        }
        val photo = if (withPhoto) PhotoOutcome.Read(passport.dg2) else PhotoOutcome.NotAsked
        return ChipData(passport.com, passport.sod, passport.dg1, passport.dg15, AccessMethod.PACE, outcome, photo = photo)
    }
}
