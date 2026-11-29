package org.smartsocialcontracts.passportproof.core.flow

import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized
import org.smartsocialcontracts.passportproof.core.chip.ChipChecks
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.MerkleTree
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.chip
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.expectedJson
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.requestInfo
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.salt
import org.smartsocialcontracts.passportproof.core.ic.hexToBytes
import java.io.File
import java.math.BigInteger

/**
 * The inputs of every circuit for every synthetic profile (tools/synthetic-passport), built by the app from the chip
 * files and compared with what the Python reference fed the circuits: the same parameters, in the same order, with the
 * same values, as the same bytes of JSON. The reference's output is committed under app/core/src/test/vectors/witness,
 * written by `app/tools/make-witness-vectors`; CI runs that again and fails if the files differ. The registry of each
 * run trusts the CSCA of its profile alone.
 */
@RunWith(Parameterized::class)
class WitnessVectorsTest(private val profile: String) {
    private val manifest = MiniJson.parse(File(vectors, "$profile.json").readText()) as Map<*, *>
    private val registration = (manifest["registration"] as List<*>).map { it as Map<*, *> }
    private val requests = (manifest["requests"] as List<*>).map { it as Map<*, *> }

    private fun toml(entry: Map<*, *>) = File(vectors, entry["inputs"] as String)

    private fun opening(): DocumentOpening {
        val opening = DocumentOpening.from(chip(profile), salt(toml(registration[2]), "leaf_salt"))
        assertEquals(BigInteger(manifest["leaf"] as String, 16), opening.leaf)
        return opening
    }

    @Test
    fun theRegistrationInputsAreTheReferences() {
        val salts = ArrayDeque(listOf(salt(toml(registration[0]), "salt_1"), salt(toml(registration[1]), "salt_2")))
        val plain = chip(profile)
        val calls = NoirWitnessBuilder { salts.removeFirst() }.registration(plain, opening(), WitnessTestSupport.trustAnchors(listOf(profile)))
        assertEquals(registration.map { it["circuit_id"] }, calls.map { it.circuitId })
        calls.forEachIndexed { i, call -> assertEquals("${call.circuitId} of $profile", expectedJson(toml(registration[i])), call.inputsJson) }
    }

    @Test
    fun theRequestInputsAreTheReferences() {
        val opening = opening()
        for (entry in requests) {
            val spec = entry["request"] as Map<*, *>
            val answered = (entry["aa_response"] as String?)?.hexToBytes()
            val leaves = listOf(opening.leaf)
            val material = RequestMaterial(
                requestInfo(spec), MerkleTree.root(leaves, MerkleTree.DOCUMENT_TREE_DEPTH), 0, MerkleTree.path(leaves, 0), (spec["current_date"] as String).toInt(),
            )
            val expected = expectedJson(toml(entry))

            for (response in listOfNotNull(answered) + listOfNotNull(answered?.let(::otherEcdsaForm))) {
                val call = NoirWitnessBuilder().request(chip(profile, response, (spec["aa_challenge"] as String).hexToBytes()), opening, material)
                assertEquals(entry["circuit_id"], call.circuitId)
                assertEquals("${entry["name"]} of $profile", expected, call.inputsJson)
            }
            if (answered == null) assertEquals(entry["circuit_id"], NoirWitnessBuilder().request(chip(profile), opening, material).circuitId)
        }
    }

    /** An ECDSA chip may answer with either (r, s) or (r, n - s), and the circuit takes the lower s: the other form must give the same inputs. */
    private fun otherEcdsaForm(response: ByteArray): ByteArray? {
        val key = SignerKey.fromDg15(chip(profile).dg15!!) as? SignerKey.Ec ?: return null
        val r = response.copyOfRange(0, key.size)
        val s = BigInteger(1, response.copyOfRange(key.size, response.size))
        return r + SignerKey.fixed(key.order.subtract(s), key.size)
    }

    @Test
    fun theChipChecksPassForTheDocument() {
        val first = requests.first()
        val spec = first["request"] as Map<*, *>
        val answered = (first["aa_response"] as String?)?.hexToBytes()
        val data: ChipData = chip(profile, answered, (spec["aa_challenge"] as String).hexToBytes())
        assertEquals(emptyList<String>(), ChipChecks.problems(data))
    }

    companion object {
        private val vectors = File(WitnessTestSupport.root, "app/core/src/test/vectors/witness")

        @JvmStatic
        @Parameterized.Parameters(name = "{0}")
        fun profiles(): List<String> = File(WitnessTestSupport.root, "tools/synthetic-passport/documents").listFiles { file -> file.isDirectory }!!.map { it.name }.sorted()
    }
}
