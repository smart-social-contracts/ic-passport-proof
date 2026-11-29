package org.smartsocialcontracts.passportproof.core.chip

import net.sf.scuba.data.Gender
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.digests.SHA1Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.RSAEngine
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters
import org.bouncycastle.crypto.signers.ISO9796d2Signer
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.jmrtd.Util
import org.jmrtd.lds.SODFile
import org.jmrtd.lds.icao.COMFile
import org.jmrtd.lds.icao.DG15File
import org.jmrtd.lds.icao.DG1File
import org.jmrtd.lds.icao.MRZInfo
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPublicKey
import java.util.Date

/**
 * A throwaway, entirely synthetic document: made-up person, a certificate that nothing trusts, and a chip key made
 * here. It stands in for tools/synthetic-passport/ until that lands. Never use real passport data in tests (BRIEF 8).
 *
 * The Active Authentication responder follows ICAO Doc 9303 part 11, 6.1.2.2 with BouncyCastle's ISO 9796-2
 * signer, which is independent of the verifier under test.
 */
class SyntheticPassport(withAa: Boolean = true, aaBits: Int = 1024, private val aaHash: String = "SHA-1") {
    val documentNumber = "S00112233"
    val birthDate = "850101"
    val expiryDate = "350101"
    val key: MrzKey = MrzKey.fromFields(documentNumber, birthDate, expiryDate)

    private val random = SecureRandom()
    private val aaPrivate: RSAPrivateCrtKey?
    val aaPublic: RSAPublicKey?
    val dg1: ByteArray
    val dg15: ByteArray?
    val com: ByteArray
    val sod: ByteArray

    init {
        val generator = KeyPairGenerator.getInstance("RSA", Util.getBouncyCastleProvider())
        if (withAa) {
            generator.initialize(aaBits, random)
            val pair = generator.generateKeyPair()
            aaPrivate = pair.private as RSAPrivateCrtKey
            aaPublic = pair.public as RSAPublicKey
        } else {
            aaPrivate = null
            aaPublic = null
        }
        val mrz = MRZInfo.createTD3MRZInfo(
            "P<", "UTO", "TESTSON", "SYNTHETIA", documentNumber, "UTO", birthDate, Gender.FEMALE, expiryDate, "",
        )
        dg1 = DG1File(mrz).encoded
        dg15 = aaPublic?.let { DG15File(it).encoded }
        com = COMFile("1.7", "4.0.0", intArrayOf(0x61, 0x75) + (if (withAa) intArrayOf(0x6F) else intArrayOf())).encoded

        // The SOD is signed by a document signer made here, with a certificate nobody trusts.
        generator.initialize(2048, random)
        val signer = generator.generateKeyPair()
        val name = X500Name("CN=Synthetic Document Signer, C=UT")
        val certificate = JcaX509CertificateConverter().getCertificate(
            JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(0), Date(4_000_000_000_000L), name, signer.public)
                .build(JcaContentSignerBuilder("SHA256withRSA").build(signer.private)),
        )
        val hash = MessageDigest.getInstance("SHA-256")
        val hashes = buildMap<Int, ByteArray> {
            put(1, hash.digest(dg1))
            // The photo is never read (R9), but a real SOD always lists it, and JMRTD insists on two entries.
            put(2, hash.digest("synthetic photo, never read".toByteArray()))
            dg15?.let { put(15, hash.digest(it)) }
        }
        sod = SODFile("SHA-256", "SHA256withRSA", hashes, signer.private, certificate).encoded
    }

    /** What the chip answers to INTERNAL AUTHENTICATE with an 8-byte challenge. */
    fun aaResponse(challenge: ByteArray): ByteArray {
        val private = checkNotNull(aaPrivate) { "This document has no Active Authentication" }
        val digest = if (aaHash == "SHA-1") SHA1Digest() else SHA256Digest()
        val signer = ISO9796d2Signer(RSAEngine(), digest, aaHash == "SHA-1") // implicit trailer 0xBC for SHA-1, as ICAO says
        signer.init(
            true,
            RSAPrivateCrtKeyParameters(
                private.modulus, private.publicExponent, private.privateExponent, private.primeP, private.primeQ,
                private.primeExponentP, private.primeExponentQ, private.crtCoefficient,
            ),
        )
        // The chip's own random M1 fills the block (ICAO 6.1.2.2); the terminal's challenge is M2.
        val m1 = ByteArray(aaPrivate.modulus.bitLength() / 8 - digest.digestSize - 2 - (if (aaHash == "SHA-1") 0 else 1)).also(random::nextBytes)
        val message = m1 + challenge
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }
}

/** Replays a [SyntheticPassport] as a chip: the same files every time, an AA answer for whatever challenge comes. */
class ReplayChipReader(private val passport: SyntheticPassport, private val flipAaBit: Boolean = false) : ChipReader {
    val challenges = mutableListOf<ByteArray?>()

    override fun read(key: MrzKey, aaChallenge: ByteArray?, onEvent: (ChipEvent) -> Unit): ChipData {
        challenges.add(aaChallenge)
        if (key.documentNumber != passport.key.documentNumber || key.birthDate != passport.birthDate || key.expiryDate != passport.expiryDate) {
            throw ChipException(ChipFailure.ACCESS_DENIED, "wrong key")
        }
        val outcome = when {
            passport.dg15 == null -> ActiveAuthOutcome.NotSupported
            aaChallenge == null -> ActiveAuthOutcome.Skipped
            else -> ActiveAuthOutcome.Done(aaChallenge, passport.aaResponse(aaChallenge).also { if (flipAaBit) it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() })
        }
        return ChipData(passport.com, passport.sod, passport.dg1, passport.dg15, AccessMethod.PACE, outcome)
    }
}
