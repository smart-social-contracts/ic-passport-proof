package org.smartsocialcontracts.passportproof.core.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.ic.hexToBytes
import java.math.BigInteger

/** Every function here is compared with the result Noir computed (see [Vectors]) or with the Python reference. */
class CryptoVectorsTest {
    private val fields = Vectors.fields("fields")
    private val country = Vectors.input("country") as String

    @Test
    fun permutationMatchesNoir() {
        assertEquals(Vectors.outputFields("permutation"), Poseidon2.permutation(fields.take(4)))
    }

    @Test
    fun permutationMatchesBarretenbergTestVector() {
        val expected = listOf(
            "01BD538C2EE014ED5141B29E9AE240BF8DB3FE5B9A38629A9647CF8D76C01737",
            "239B62E7DB98AA3A2A8F6A0D2FA1709E7A35959AA6C7034814D9DAA90CBAC662",
            "04CBB44C61D928ED06808456BF758CBF0C18D1E15A7B6DBC8245FA7515D5E3CB",
            "2E11C5CFF2A22C64D01304B778D78F6998EFF1AB73163A35603F54794C30847A",
        ).map { BigInteger(it, 16) }
        assertEquals(expected, Poseidon2.permutation((0L..3L).map(BigInteger::valueOf)))
    }

    @Test
    fun hashMatchesNoirForEveryLength() {
        val expected = Vectors.outputFields("hash_by_length")
        assertEquals(fields.size + 1, expected.size)
        expected.forEachIndexed { length, digest ->
            assertEquals(digest, Poseidon2.hash(fields, length))
            assertEquals(digest, Poseidon2.hash(fields.take(length)))
        }
    }

    @Test
    fun hashDependsOnTheLengthAndRejectsNonFieldInputs() {
        assertEquals(false, Poseidon2.hash(listOf(1, 2, 0).map(Int::toBigInteger)) == Poseidon2.hash(listOf(1, 2).map(Int::toBigInteger)))
        assertThrows(IllegalArgumentException::class.java) { Poseidon2.hash(Poseidon2.FIELD_MODULUS) }
        assertThrows(IllegalArgumentException::class.java) { Poseidon2.hash(BigInteger.valueOf(-1)) }
        assertThrows(IllegalArgumentException::class.java) { Poseidon2.hash(listOf(BigInteger.ONE), 2) }
    }

    @Test
    fun packingMatchesNoir() {
        assertEquals(Vectors.outputFields("pack_3"), Packing.packBe31("UTO".toByteArray()))
        assertEquals(Vectors.outputFields("pack_95"), Packing.packBe31(Packing.pad(Vectors.bytes("dg1"), 95)))
        val data = ByteArray(33) { (it + 1).toByte() }
        assertEquals(listOf(BigInteger(1, data.copyOfRange(2, 33)), BigInteger.valueOf(0x0102)), Packing.packBe31(data))
        assertThrows(IllegalArgumentException::class.java) { Packing.pad(ByteArray(5), 4) }
    }

    @Test
    fun merkleRootsMatchNoir() {
        val path24 = Vectors.fields("path_24")
        val path16 = Vectors.fields("path_16")
        assertEquals(Vectors.outputField("root_24"), MerkleTree.rootFromPath(fields[0], Vectors.inputField("index_24").toLong(), path24))
        assertEquals(Vectors.outputField("root_16"), MerkleTree.rootFromPath(fields[1], Vectors.inputField("index_16").toLong(), path16))
    }

    @Test
    fun everyPathLeadsToTheRoot() {
        val leaves = (7L..11L).map(BigInteger::valueOf)
        val root = MerkleTree.root(leaves, 4)
        leaves.forEachIndexed { index, leaf ->
            assertEquals(root, MerkleTree.rootFromPath(leaf, index.toLong(), MerkleTree.path(leaves, index, 4)))
        }
        assertEquals(24, MerkleTree.path(listOf(BigInteger.ONE, BigInteger.TWO, BigInteger.TEN), 2).size)
        assertEquals(MerkleTree.emptyRoots(24)[24], MerkleTree.root(emptyList(), 24))
    }

    @Test
    fun rootEqualsTheNaiveFullTree() {
        fun naive(leaves: List<BigInteger>, depth: Int): BigInteger {
            var level = leaves + List((1 shl depth) - leaves.size) { BigInteger.ZERO }
            while (level.size > 1) level = level.chunked(2).map { (l, r) -> MerkleTree.node(l, r) }
            return level.single()
        }
        for (count in 0..7) {
            val leaves = List(count) { BigInteger.valueOf(100L + it) }
            assertEquals("count $count", naive(leaves, 3), MerkleTree.root(leaves, 3))
        }
    }

    @Test
    fun trustAnchorLeavesMatchNoir() {
        val expiry = Vectors.inputField("csca_expiry").toLong()
        val fingerprint = Vectors.inputField("csca_fingerprint")
        assertEquals(Vectors.outputField("csca_leaf_rsa_4096"), CscaTree.leaf(country, Vectors.bytes("rsa_4096_key"), expiry, fingerprint))
        assertEquals(Vectors.outputField("csca_leaf_p384"), CscaTree.leaf(country, Vectors.bytes("p384_key"), expiry, fingerprint))
    }

    @Test
    fun fingerprintAndTrustAnchorPaths() {
        val der = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01)
        assertEquals(
            BigInteger(1, java.security.MessageDigest.getInstance("SHA-256").digest(der).copyOfRange(0, 31)),
            CscaTree.fingerprint(der),
        )
        val leaves = (1..3).map { CscaTree.leaf("UTO", ByteArray(96) { _ -> it.toByte() }, 2_051_222_400L, BigInteger.valueOf(it.toLong())) }
        val root = CscaTree.root(leaves)
        leaves.forEachIndexed { index, leaf ->
            val siblings = CscaTree.path(leaves, index)
            assertEquals(16, siblings.size)
            assertEquals(root, MerkleTree.rootFromPath(leaf, index.toLong(), siblings))
        }
    }

    @Test
    fun documentCommitmentsMatchNoir() {
        val dg1 = Vectors.bytes("dg1")
        val eContent = Vectors.bytes("e_content")
        assertEquals(Vectors.outputField("comm_1"), DocumentCommitments.comm1(fields[2], country, Vectors.bytes("tbs_certificate")))
        val secret = DocumentCommitments.privateNullifier(dg1, eContent, Vectors.bytes("sod_signature_rsa_2048"))
        assertEquals(Vectors.outputField("private_nullifier_rsa_2048"), secret)
        assertEquals(
            Vectors.outputField("private_nullifier_p256"),
            DocumentCommitments.privateNullifier(dg1, eContent, Vectors.bytes("sod_signature_p256")),
        )
        assertEquals(
            Vectors.outputField("comm_2"),
            DocumentCommitments.comm2(fields[3], country, Vectors.bytes("signed_attributes"), dg1, eContent, secret),
        )
    }

    @Test
    fun documentLeafAndNullifierMatchNoir() {
        val dg1 = Vectors.bytes("dg1")
        val secret = Vectors.outputField("private_nullifier_rsa_2048")
        assertEquals(Vectors.outputField("dg15_hash"), DocumentCommitments.dg15Hash(Vectors.bytes("dg15")))
        assertEquals(Vectors.outputField("leaf"), DocumentCommitments.documentLeaf(fields[4], dg1, secret, Vectors.bytes("dg15")))
        assertEquals(Vectors.outputField("leaf_without_dg15"), DocumentCommitments.documentLeaf(fields[4], dg1, secret, null))
        assertEquals(BigInteger.ZERO, DocumentCommitments.dg15Hash(null))
        assertEquals(BigInteger.ZERO, DocumentCommitments.dg15Hash(ByteArray(0)))
        assertEquals(Vectors.outputField("nullifier"), DocumentCommitments.scopedNullifier(secret, fields[5]))
    }

    @Test
    fun aaChallengeOfTheBindingMatchesNoir() {
        val binding = Vectors.inputField("binding_hi")
        val expected = (Vectors.output("aa_challenge") as List<*>).map { Vectors.field(it).toInt().toByte() }.toByteArray()
        // binding_hi is the top 128 bits of the binding; the challenge is its first eight bytes.
        val bindingBytes = Protocol_u128(binding) + ByteArray(16)
        assertArrayEquals(expected, org.smartsocialcontracts.passportproof.core.protocol.Protocol.aaChallenge(bindingBytes))
    }

    private fun Protocol_u128(value: BigInteger): ByteArray = org.smartsocialcontracts.passportproof.core.protocol.Protocol.u256be(value).copyOfRange(16, 32)

    @Test
    fun publicInputsFollowTheLayout() {
        val request = mapOf(
            "tree_root" to 11, "scope_id" to 12, "binding_hi" to 13, "binding_lo" to 14, "current_date" to 20261129, "mask" to 7,
            "min_age" to 18, "nullifier" to 15, "nationality" to 0x55544F, "chip_auth" to PublicInputs.CHIP_AUTH_AA_FRESH,
        ).mapValues { BigInteger.valueOf(it.value.toLong()) }
        val data = PublicInputs.pack("request_noaa", request)
        assertEquals(320, data.size)
        assertEquals(request, PublicInputs.parse("request_aa_rsa", data))
        assertEquals("UTO", PublicInputs.nationalityText(BigInteger.valueOf(0x55544F)))
        assertEquals(null, PublicInputs.nationalityText(BigInteger.ZERO))
    }

    @Test
    fun registrationLayouts() {
        assertEquals(listOf("csca_root", "comm_1"), PublicInputs.layout("reg_dsc_rsa4096_sha256"))
        assertEquals(listOf("comm_1", "comm_2"), PublicInputs.layout("reg_sod_p256_sha256"))
        assertEquals(listOf("comm_2", "leaf"), PublicInputs.layout("reg_dg_sha256"))
        val data = PublicInputs.pack("reg_dg_sha256", mapOf("comm_2" to BigInteger.ONE, "leaf" to Poseidon2.FIELD_MODULUS.subtract(BigInteger.ONE)))
        assertArrayEquals(("00".repeat(31) + "01" + Poseidon2.FIELD_MODULUS.subtract(BigInteger.ONE).toString(16).padStart(64, '0')).hexToBytes(), data)
    }

    @Test
    fun publicInputsRejectWhatTheyShould() {
        assertThrows(IllegalArgumentException::class.java) { PublicInputs.layout("nonsense") }
        assertThrows(IllegalArgumentException::class.java) { PublicInputs.pack("reg_dg_sha256", mapOf("comm_2" to BigInteger.ONE)) }
        assertThrows(IllegalArgumentException::class.java) { PublicInputs.parse("reg_dg_sha256", ByteArray(63)) }
        assertThrows(IllegalArgumentException::class.java) { PublicInputs.parse("reg_dg_sha256", ByteArray(64) { 0xFF.toByte() }) }
        assertThrows(IllegalArgumentException::class.java) { PublicInputs.pack("reg_dg_sha256", mapOf("comm_2" to BigInteger.ONE, "leaf" to Poseidon2.FIELD_MODULUS)) }
    }
}
