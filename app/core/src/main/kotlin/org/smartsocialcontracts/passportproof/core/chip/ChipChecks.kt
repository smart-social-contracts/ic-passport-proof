package org.smartsocialcontracts.passportproof.core.chip

import org.jmrtd.lds.SODFile
import org.jmrtd.lds.icao.DG15File
import java.io.ByteArrayInputStream
import java.io.IOException
import java.security.MessageDigest

/**
 * Sanity checks on what was read, done on the phone so that a bad read or a damaged document is caught in seconds
 * instead of after the proof. The signature chain from the state's certificate down to the SOD is checked inside the
 * proof, not here: the phone holds no trust anchors (docs/design/protocol.md section 2).
 */
object ChipChecks {
    /** An empty list means the data hangs together. Each entry is a plain sentence for the user. */
    fun problems(data: ChipData): List<String> {
        val sod = try {
            SODFile(ByteArrayInputStream(data.sod))
        } catch (e: IOException) {
            return listOf("The chip's security file could not be read.")
        } catch (e: RuntimeException) {
            return listOf("The chip's security file could not be read.")
        }
        val problems = mutableListOf<String>()
        val hashes = sod.dataGroupHashes
        val digest = try {
            MessageDigest.getInstance(sod.digestAlgorithm)
        } catch (e: java.security.NoSuchAlgorithmException) {
            return listOf("The chip uses a hash function this app does not know.")
        }
        fun matches(number: Int, file: ByteArray?): Boolean = file != null && hashes[number]?.contentEquals(digest.digest(file)) == true

        if (!matches(1, data.dg1)) problems.add("The chip's data does not match its security file (DG1). The document may be damaged.")
        if (data.dg15 != null && !matches(15, data.dg15)) problems.add("The chip's authentication key does not match its security file (DG15).")
        if (data.dg15 == null && 15 in hashes) problems.add("The chip's authentication key was not read.")
        if (data.dg14 != null && !matches(14, data.dg14)) problems.add("The chip's authentication settings do not match its security file (DG14).")

        val outcome = data.activeAuth
        if (outcome is ActiveAuthOutcome.Done) {
            val key = data.dg15?.let { DG15File(ByteArrayInputStream(it)).publicKey }
            if (key == null || !ActiveAuthVerifier.verify(key, outcome.challenge, outcome.response)) {
                problems.add("The chip's answer to the authentication challenge is not valid.")
            }
        }
        return problems
    }
}
