package org.smartsocialcontracts.passportproof.core.flow

import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.DocumentCommitments
import org.smartsocialcontracts.passportproof.core.crypto.Poseidon2
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.math.BigInteger
import java.security.SecureRandom

/**
 * What opens a document leaf: the salt and the data behind it (protocol section 2). It is the secret that links this
 * phone to its registration, so it is kept in memory, or stored encrypted only if the user opts in (R1).
 */
class DocumentOpening(val salt: BigInteger, val dg1: ByteArray, val privateNullifier: BigInteger, val dg15: ByteArray?) {
    val leaf: BigInteger = DocumentCommitments.documentLeaf(salt, dg1, privateNullifier, dg15)

    /** True if this opening belongs to the document that was just read. */
    fun isFor(chip: ChipData): Boolean = dg1.contentEquals(chip.dg1) && (dg15 ?: ByteArray(0)).contentEquals(chip.dg15 ?: ByteArray(0))

    fun encode(): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).apply {
            writeByte(FORMAT_VERSION)
            writeFixed(salt)
            writeFixed(privateNullifier)
            writeShort(dg1.size); write(dg1)
            writeShort(dg15?.size ?: 0); dg15?.let { write(it) }
        }
        return out.toByteArray()
    }

    companion object {
        private const val FORMAT_VERSION = 1

        /** A fresh opening for a document just read: a random salt, and the private nullifier from its SOD. */
        fun from(chip: ChipData, random: SecureRandom = secureRandom): DocumentOpening = from(chip, randomSalt(random))

        private val secureRandom = SecureRandom()

        /**
         * A blinding value: a uniformly random element of the BN254 scalar field, from [random] only. A salt that anyone
         * can guess (a constant, or derived from the document) would let whoever holds the document signer certificate or
         * the chip data recompute the document's commitments and find it in the registry, so every salt of every
         * registration is drawn fresh, here, and nowhere else. Rejection sampling keeps it uniform over the field.
         */
        fun randomSalt(random: SecureRandom = secureRandom): BigInteger {
            while (true) {
                val candidate = BigInteger(Poseidon2.FIELD_MODULUS.bitLength(), random)
                if (candidate < Poseidon2.FIELD_MODULUS) return candidate
            }
        }

        fun from(chip: ChipData, salt: BigInteger): DocumentOpening {
            val sod = SodParts.parse(chip.sod)
            return DocumentOpening(
                salt = salt,
                dg1 = chip.dg1,
                privateNullifier = DocumentCommitments.privateNullifier(chip.dg1, sod.eContent, sod.signature),
                dg15 = chip.dg15,
            )
        }

        fun decode(bytes: ByteArray): DocumentOpening {
            val input = DataInputStream(ByteArrayInputStream(bytes))
            require(input.readUnsignedByte() == FORMAT_VERSION) { "Unknown opening format" }
            val salt = input.readFixed()
            val nullifier = input.readFixed()
            val dg1 = ByteArray(input.readUnsignedShort()).also(input::readFully)
            val dg15Length = input.readUnsignedShort()
            val dg15 = if (dg15Length == 0) null else ByteArray(dg15Length).also(input::readFully)
            require(input.available() == 0) { "Trailing bytes after the opening" }
            return DocumentOpening(salt, dg1, nullifier, dg15)
        }

        private fun DataOutputStream.writeFixed(value: BigInteger) {
            val raw = value.toByteArray().dropWhile { it.toInt() == 0 }.toByteArray()
            write(ByteArray(32 - raw.size)); write(raw)
        }

        private fun DataInputStream.readFixed(): BigInteger = BigInteger(1, ByteArray(32).also(::readFully))
    }
}

/** Where an opening is kept between runs, if the user agreed to that. One document at most. */
interface OpeningStore {
    fun load(): DocumentOpening?
    fun save(opening: DocumentOpening)

    /** Deletes the stored opening and the key that protects it, so that nothing of it remains. */
    fun delete()
    fun exists(): Boolean
}

/** A store that keeps nothing: the default, so that nothing is stored unless the user opts in. */
object NoOpeningStore : OpeningStore {
    override fun load(): DocumentOpening? = null
    override fun save(opening: DocumentOpening) = Unit
    override fun delete() = Unit
    override fun exists() = false
}
