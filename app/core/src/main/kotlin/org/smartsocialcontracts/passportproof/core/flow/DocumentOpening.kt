package org.smartsocialcontracts.passportproof.core.flow

import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.DocumentCommitments
import org.smartsocialcontracts.passportproof.core.crypto.Poseidon2
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.math.BigInteger
import java.security.SecureRandom

/**
 * What opens a document leaf: the salt and the data behind it (protocol section 2). It is the secret that links this
 * phone to its registration, so it lives in memory only. What is kept of a document the user chose to remember is a
 * `RememberedDocument`: the salt and the private nullifier, without the chip's files (R1).
 */
class DocumentOpening(val salt: BigInteger, val dg1: ByteArray, val privateNullifier: BigInteger, val dg15: ByteArray?) {
    val leaf: BigInteger = DocumentCommitments.documentLeaf(salt, dg1, privateNullifier, dg15)

    companion object {
        private const val FIRST_VERSION_FORMAT = 1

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

        /**
         * Reads the form in which version 0.1.0-rc.1 kept its one remembered document: the whole opening, DG1 included.
         * Nothing writes this form any more; it is read once, to move that document into the list of remembered ones.
         */
        fun decode(bytes: ByteArray): DocumentOpening {
            val input = DataInputStream(ByteArrayInputStream(bytes))
            require(input.readUnsignedByte() == FIRST_VERSION_FORMAT) { "Unknown opening format" }
            val salt = input.readFixed()
            val nullifier = input.readFixed()
            val dg1 = ByteArray(input.readUnsignedShort()).also(input::readFully)
            val dg15Length = input.readUnsignedShort()
            val dg15 = if (dg15Length == 0) null else ByteArray(dg15Length).also(input::readFully)
            require(input.available() == 0) { "Trailing bytes after the opening" }
            return DocumentOpening(salt, dg1, nullifier, dg15)
        }

        private fun DataInputStream.readFixed(): BigInteger = BigInteger(1, ByteArray(32).also(::readFully))
    }
}
