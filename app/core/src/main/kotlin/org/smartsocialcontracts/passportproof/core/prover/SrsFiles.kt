package org.smartsocialcontracts.passportproof.core.prover

import java.io.File
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

/**
 * The structured reference string the prover reads (a directory with `bn254_g1.dat` and `bn254_g2.dat`): the first 2^19
 * G1 points and the G2 point of Aztec's ceremony, as `app/prover-native/srs.sh` makes them. 2^19 because
 * `reg_dsc_p384_sha384` has 514,429 gates. Four circuits (`reg_dsc` and `reg_sod` for `p521` and `brainpoolp512r1`) have
 * more and need 2^20 points, which this build does not ship. The files are shipped in the APK, copied once into the app's
 * private storage, and checked against these hashes before the prover first uses them; a file that does not match is
 * replaced from the APK, and an APK whose file does not match is refused.
 */
class SrsFiles(private val expected: Map<String, String> = PINNED) {
    /** Makes sure [dir] holds both files with the pinned hashes, copying from [open] where one is missing or wrong. */
    @Throws(ProverException::class)
    fun ensure(dir: File, open: (name: String) -> InputStream): File {
        dir.mkdirs()
        for ((name, hash) in expected) {
            val target = File(dir, name)
            if (target.isFile && sha256(target.inputStream()) == hash) continue
            val partial = File(dir, "$name.part")
            try {
                open("srs/$name").use { input -> partial.outputStream().use { input.copyTo(it) } }
            } catch (e: IOException) {
                partial.delete()
                throw ProverException("The SRS file $name is not part of this build", e)
            }
            if (sha256(partial.inputStream()) != hash) {
                partial.delete()
                throw ProverException("The SRS file $name in this build is not the pinned one")
            }
            if (!partial.renameTo(target)) throw ProverException("The SRS file $name could not be stored")
        }
        return dir
    }

    private fun sha256(input: InputStream): String = input.use {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(1 shl 16)
        while (true) {
            val n = it.read(buffer)
            if (n < 0) break
            digest.update(buffer, 0, n)
        }
        digest.digest().joinToString("") { b -> "%02x".format(b) }
    }

    companion object {
        const val G1 = "bn254_g1.dat"
        const val G2 = "bn254_g2.dat"

        /** The values of app/prover-native/srs.sh; SrsFilesTest fails if they drift apart. */
        val PINNED = mapOf(
            G1 to "ea7b37bb4e1840b5632675fb2d79873ac0a1598374d3087344ba0e980736b8ac",
            G2 to "01797bfc4de5a96f0e516a9ea4537d18786dc30cb991aca4274c95822b69c32f",
        )
    }
}
