package org.smartsocialcontracts.passportproof.core.flow

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.chip.ReplayChipReader
import org.smartsocialcontracts.passportproof.core.chip.ToolPassport
import org.smartsocialcontracts.passportproof.core.crypto.MerkleTree
import org.smartsocialcontracts.passportproof.core.crypto.Poseidon2
import org.smartsocialcontracts.passportproof.core.crypto.PublicInputs
import org.smartsocialcontracts.passportproof.core.documents.Documents
import org.smartsocialcontracts.passportproof.core.protocol.CscaEntry
import org.smartsocialcontracts.passportproof.core.protocol.Protocol
import java.math.BigInteger
import java.security.SecureRandom

/**
 * Two rules from the circuit review. Blinding values must be unguessable: a salt that is constant, derived from the
 * document or reused would let anyone holding the document signer certificate or the chip data recompute the document's
 * commitments and find it in the registry. And a request proof must use the registry's latest root, not one the phone
 * remembers: the root of its own registration would tie its requests together.
 */
class PrivacyTest {
    /** Counts what is drawn from it, to show that salts come from the SecureRandom they are given. */
    private class CountingRandom : SecureRandom() {
        var calls = 0
        override fun nextBytes(bytes: ByteArray) {
            calls++
            super.nextBytes(bytes)
        }
    }

    private val passport = ToolPassport.rsaAa()
    private val chip = ReplayChipReader(passport).read(passport.key, null) {}

    @Test
    fun saltsAreUniformFieldElementsDrawnFromTheGivenSecureRandom() {
        val random = CountingRandom()
        val salts = List(600) { DocumentOpening.randomSalt(random) }
        assertTrue("the salts come from the SecureRandom", random.calls >= salts.size)
        assertTrue("every salt is a field element", salts.all { it.signum() >= 0 && it < Poseidon2.FIELD_MODULUS })
        assertEquals("no salt repeats", salts.size, salts.toSet().size)
        // Uniform over the whole field: values above 2^253 occur (about a third of them), and so do small ones.
        assertTrue(salts.any { it.bitLength() == Poseidon2.FIELD_MODULUS.bitLength() })
        assertTrue(salts.any { it.bitLength() < Poseidon2.FIELD_MODULUS.bitLength() - 4 })
        val mean = salts.fold(BigInteger.ZERO, BigInteger::add).divide(BigInteger.valueOf(salts.size.toLong()))
        val ratio = mean.toDouble() / Poseidon2.FIELD_MODULUS.toDouble()
        assertTrue("the mean is about half the modulus, was $ratio", ratio in 0.4..0.6)
    }

    @Test
    fun theLeafSaltOfAnOpeningIsFreshEveryTimeAndNotDerivedFromTheDocument() {
        val random = CountingRandom()
        val openings = List(20) { DocumentOpening.from(chip, random) }
        assertTrue(random.calls >= openings.size)
        assertEquals(openings.size, openings.map { it.salt }.toSet().size)
        assertEquals("the document does not change, so neither does its private nullifier", 1, openings.map { it.privateNullifier }.toSet().size)
        assertEquals("a fresh salt gives a fresh leaf", openings.size, openings.map { it.leaf }.toSet().size)
        for (opening in openings) {
            assertNotEquals(opening.privateNullifier, opening.salt)
        }
    }

    private fun saltOf(json: String, name: String) = BigInteger(Regex("\"$name\":\"(\\d+)\"").find(json)!!.groupValues[1])

    private fun trustAnchors(): List<CscaEntry> {
        // The scenario's registry, as in WitnessFixturesTest.
        val test = WitnessFixturesTest()
        return test.anchorsForTests()
    }

    @Test
    fun everyRegistrationUsesNewSalts() {
        val random = CountingRandom()
        val builder = NoirWitnessBuilder(random)
        val anchors = trustAnchors()
        val seen = mutableListOf<BigInteger>()
        repeat(5) {
            val opening = DocumentOpening.from(chip, random)
            val calls = builder.registration(chip, opening, anchors)
            seen += saltOf(calls[0].inputsJson, "salt_1")
            seen += saltOf(calls[1].inputsJson, "salt_1")
            seen += saltOf(calls[1].inputsJson, "salt_2")
            seen += saltOf(calls[2].inputsJson, "salt_2")
            seen += saltOf(calls[2].inputsJson, "leaf_salt")
            // The same salt links the proofs of one registration, and only those.
            assertEquals(saltOf(calls[0].inputsJson, "salt_1"), saltOf(calls[1].inputsJson, "salt_1"))
            assertEquals(saltOf(calls[1].inputsJson, "salt_2"), saltOf(calls[2].inputsJson, "salt_2"))
            assertEquals(opening.salt, saltOf(calls[2].inputsJson, "leaf_salt"))
        }
        assertTrue("the builder draws from the SecureRandom it was given", random.calls > 0)
        // Per registration: salt_1, salt_2 and leaf_salt, each shared by two of its proofs. 5 registrations, 15 values.
        val distinct = seen.toSet()
        assertEquals(15, distinct.size)
        assertTrue(distinct.all { it < Poseidon2.FIELD_MODULUS })
    }

    @Test
    fun theBuilderDoesNotFallBackToAnythingGuessable() {
        // Two builders with their own randomness never agree, and neither agrees with the document's data.
        val anchors = trustAnchors()
        val opening = DocumentOpening.from(chip, SecureRandom())
        val a = NoirWitnessBuilder().registration(chip, opening, anchors)
        val b = NoirWitnessBuilder().registration(chip, opening, anchors)
        for (name in listOf("salt_1")) assertNotEquals(saltOf(a[0].inputsJson, name), saltOf(b[0].inputsJson, name))
        assertNotEquals(saltOf(a[1].inputsJson, "salt_2"), saltOf(b[1].inputsJson, "salt_2"))
        val guessable = listOf(BigInteger.ZERO, BigInteger.ONE, opening.privateNullifier, BigInteger(1, chip.dg1), BigInteger(1, Protocol.u256be(BigInteger.TEN)))
        for (call in a) for (name in listOf("salt_1", "salt_2", "leaf_salt")) {
            if (call.inputsJson.contains("\"$name\"")) assertTrue(saltOf(call.inputsJson, name) !in guessable)
        }
    }

    // The tree root of a request proof.

    private fun rootOf(proof: org.smartsocialcontracts.passportproof.core.protocol.ProofData): BigInteger =
        PublicInputs.parse(proof.circuitId, proof.publicInputs).getValue("tree_root")

    private fun flow(registry: FakeRegistry) =
        ProofFlow(registry, FakeProver(), fakeCircuits, FakeWitnessBuilder(), { 1_795_000_000_000L })

    private fun requestFor(id: Long) = TestRequests.build(requestId = id)

    private fun chipFor(request: org.smartsocialcontracts.passportproof.core.protocol.RequestInfo) =
        ReplayChipReader(passport).read(passport.key, Protocol.aaChallenge(request.binding)) {}

    /** Answers a request as the app does for a user who remembers the document: with its remembered opening, or a fresh one that is then remembered. */
    private fun answer(registry: FakeRegistry, documents: Documents, id: Long) {
        val request = requestFor(id)
        val chip = chipFor(request)
        val opening = documents.find(chip)?.opening(chip) ?: DocumentOpening.from(chip).also { documents.remember(it, "", showName = false) }
        flow(registry).run(request, chip, opening) {}
    }

    @Test
    fun everyRequestUsesTheRegistrysLatestRootNotAnEarlierOne() {
        val registry = FakeRegistry()
        val documents = Documents(MemoryDocumentStorage(), MemoryFirstVersion())
        val roots = mutableListOf<BigInteger>()
        for (id in 1L..4L) {
            answer(registry, documents, id)
            roots += rootOf(registry.submitted.last().second)
            assertEquals("the root is the registry's current one", BigInteger(1, registry.documentTree().root), roots.last())
            // Other people register between this person's requests.
            registry.leaves.add(BigInteger.valueOf(1_000 + id))
        }
        assertEquals("a new root each time: nothing is reused from the phone's own registration", 4, roots.toSet().size)
        assertEquals("the remembered document registered once", 1, registry.registered.size)
    }

    @Test
    fun theRootIncludesWhatWasRegisteredWhileThePhoneWasRegistering() {
        val registry = FakeRegistry()
        registry.duringRegistration = { registry.leaves.add(BigInteger.valueOf(777)) }
        val request = requestFor(1)
        val chip = chipFor(request)
        flow(registry).run(request, chip, DocumentOpening.from(chip)) {}
        val expected = MerkleTree.root(registry.leaves, MerkleTree.DOCUMENT_TREE_DEPTH)
        assertEquals("the proof's root is the one after the other registration, not the one right after this phone's own", expected, rootOf(registry.submitted.single().second))
        assertEquals(2, registry.leaves.size)
    }

    @Test
    fun noRootIsKeptBetweenRuns() {
        // What is remembered on the phone is what opens the leaf, never a root or the leaves.
        val storage = MemoryDocumentStorage()
        val registry = FakeRegistry()
        answer(registry, Documents(storage, MemoryFirstVersion()), 1)
        val remembered = BigInteger(1, storage.records.values.single())
        for (root in registry.leaves + listOf(BigInteger(1, registry.documentTree().root))) {
            assertTrue("the remembered document does not contain the root or a leaf", !remembered.toString(16).contains(root.toString(16).padStart(8, '0')))
        }
    }
}
