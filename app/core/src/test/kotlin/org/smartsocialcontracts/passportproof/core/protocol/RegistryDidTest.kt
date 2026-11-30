package org.smartsocialcontracts.passportproof.core.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.flow.TestRequests
import org.smartsocialcontracts.passportproof.core.ic.Candid
import org.smartsocialcontracts.passportproof.core.ic.CandidValue
import org.smartsocialcontracts.passportproof.core.ic.CanisterCalls
import org.smartsocialcontracts.passportproof.core.ic.Principal
import org.smartsocialcontracts.passportproof.core.ic.toHex
import java.io.File

/**
 * Reads canisters/registry/registry.did from the repository and checks what the app sends and decodes against it: the
 * method names and argument types, the records and variants. If the canister's interface changes without the app,
 * this fails in CI instead of the app failing on a phone.
 */
class RegistryDidTest {
    private val did = DidFile.read(File(requireNotNull(System.getProperty("repo.root")), "canisters/registry/registry.did"))
    private val codec = DidCodec(did)
    private val canister = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")

    /** A canister that answers from a script and records how it was called. */
    private class Scripted(val answer: (String, ByteArray) -> ByteArray) : CanisterCalls {
        val calls = mutableListOf<Triple<String, String, ByteArray>>()
        override fun call(canister: Principal, method: String, arg: ByteArray) = answer(method, arg).also { calls.add(Triple("call", method, arg)) }
        override fun query(canister: Principal, method: String, arg: ByteArray) = answer(method, arg).also { calls.add(Triple("query", method, arg)) }
    }

    private fun method(name: String) = did.methods[name] ?: error("registry.did has no method $name")

    private fun reply(name: String, overrides: Map<String, CandidValue> = emptyMap(), case: Map<String, String> = emptyMap(), value: CandidValue? = null): ByteArray {
        val m = method(name)
        return codec.encode(m.results, listOf(value ?: codec.sample(m.results.single(), overrides, case)))
    }

    private val proof = ProofData("request_noaa", ByteArray(40) { it.toByte() }, ByteArray(64) { 1 })
    private val proofValue = CandidValue.record(
        "circuit_id" to CandidValue.Text("request_noaa"),
        "proof" to CandidValue.Blob(proof.proof),
        "public_inputs" to CandidValue.Blob(proof.publicInputs),
    )

    @Test
    fun theMethodsTheAppCallsExistAndAreCalledTheRightWay() {
        // request_info is a query method of the canister, but the app calls it replicated, so that a boundary node cannot change what is shown.
        val expectedKind = mapOf(
            "request_info" to "call", "submit_proof" to "call", "register_document" to "call",
            "document_tree" to "query", "leaves" to "query", "csca_entries" to "query",
        )
        val registry = Scripted { name, _ ->
            when (name) {
                "request_info" -> reply(name, TestRequests.fields())
                "submit_proof" -> reply(name, case = mapOf("" to "Ok"))
                "register_document" -> reply(name, case = mapOf("" to "Ok"))
                else -> reply(name)
            }
        }
        val client = RegistryClient(registry, canister)
        client.requestInfo(7)
        client.documentTree()
        client.leaves(5, 10)
        client.cscaEntries(3, 20)
        client.registerDocument(7, listOf(proof))
        client.submitProof(7, proof)
        assertEquals(expectedKind.keys, registry.calls.map { it.second }.toSet())
        for ((kind, name, _) in registry.calls) assertEquals("how $name is called", expectedKind.getValue(name), kind)
        // What the app calls as a query must be a query in the canister.
        assertEquals(true, method("request_info").isQuery)
        assertEquals(setOf("document_tree", "leaves", "csca_entries"), expectedKind.filterValues { it == "query" }.keys - "request_info")
        for (name in listOf("document_tree", "leaves", "csca_entries", "request_info")) assertTrue("$name is a query method", method(name).isQuery)
        for (name in listOf("submit_proof", "register_document")) assertFalse("$name is an update method", method(name).isQuery)
    }

    @Test
    fun theArgumentsTheAppSendsAreEncodedAsTheDidSays() {
        val registry = Scripted { name, _ ->
            when (name) {
                "request_info" -> reply(name, TestRequests.fields())
                "submit_proof", "register_document" -> reply(name, case = mapOf("" to "Ok"))
                else -> reply(name)
            }
        }
        val client = RegistryClient(registry, canister)
        client.requestInfo(7)
        client.documentTree()
        client.leaves(5, 10)
        client.cscaEntries(3, 20)
        client.registerDocument(7, listOf(proof, proof))
        client.submitProof(7, proof)
        val sent = registry.calls.associate { (_, name, arg) -> name to arg }
        fun expected(name: String, vararg values: CandidValue) = codec.encode(method(name).args, values.toList()).toHex()
        assertEquals(expected("request_info", CandidValue.nat(7)), sent.getValue("request_info").toHex())
        assertEquals(expected("document_tree"), sent.getValue("document_tree").toHex())
        assertEquals(expected("leaves", CandidValue.nat(5), CandidValue.nat(10)), sent.getValue("leaves").toHex())
        assertEquals(expected("csca_entries", CandidValue.nat(3), CandidValue.nat(20)), sent.getValue("csca_entries").toHex())
        assertEquals(expected("register_document", CandidValue.nat(7), CandidValue.Vec(listOf(proofValue, proofValue))), sent.getValue("register_document").toHex())
        assertEquals(expected("submit_proof", CandidValue.nat(7), proofValue), sent.getValue("submit_proof").toHex())
    }

    @Test
    fun everyRequestStatusIsKnownToTheApp() {
        val cases = did.variant("RequestStatus").cases.map { it.first }
        assertEquals(cases.toSet(), RequestInfo.statusNames.toSet())
        for (case in cases) {
            val fields = TestRequests.fields() + ("status" to CandidValue.Variant(Candid.idHash(case), CandidValue.Null))
            val registry = Scripted { name, _ -> reply(name, fields) }
            val info = RegistryClient(registry, canister).requestInfo(7)!!
            assertEquals(case, info.status)
            assertEquals("only an open request can be approved: $case", case == "Open", Consent.of(info, nowMs = 0).blocked == null)
        }
    }

    @Test
    fun theRequestRecordHasEveryFieldTheAppReads() {
        val fields = did.record("RequestInfo").fields.map { it.first }
        for (name in listOf("requester", "scope", "mask", "min_age", "expires_at_ns", "nonce", "scope_id", "binding", "aa_challenge", "status", "environment", "return_url")) {
            assertTrue("RequestInfo.$name", name in fields)
        }
        val info = RegistryClient(Scripted { n, _ -> reply(n, TestRequests.fields()) }, canister).requestInfo(7)!!
        assertEquals("production", info.environment)
        assertNull("the sample text is no link", info.returnLink)
        val link = TestRequests.fields() + ("return_url" to CandidValue.Opt(CandidValue.Text("https://service.example/done")))
        assertEquals("service.example", RegistryClient(Scripted { n, _ -> reply(n, link) }, canister).requestInfo(7)!!.returnLink?.host)
        assertNull(RegistryClient(Scripted { n, _ -> reply(n, value = CandidValue.Opt(null)) }, canister).requestInfo(7))
    }

    @Test
    fun everyChipAuthCaseIsKnownToTheApp() {
        val cases = did.variant("ChipAuth").cases.map { it.first }
        assertEquals(cases.toSet(), ChipAuth.entries.map { it.caseName }.toSet())
        for (case in cases) {
            val verified = RegistryClient(Scripted { n, _ -> reply(n, case = mapOf("" to "Ok", "chip_auth" to case)) }, canister).submitProof(7, proof)
            assertEquals(case, verified.chipAuth.caseName)
        }
    }

    @Test
    fun theVerifiedRecordIsDecodedFieldByField() {
        val overrides = mapOf(
            "request_id" to CandidValue.nat(7),
            "nullifier" to CandidValue.Blob(ByteArray(32) { 5 }),
            "nationality" to CandidValue.Opt(CandidValue.Text("UTO")),
            "age_over" to CandidValue.Opt(CandidValue.nat(18)),
            "expiry_checked" to CandidValue.Bool(true),
            "verified_at_ns" to CandidValue.nat(123456),
            "environment" to CandidValue.Text("test"),
        )
        val v = RegistryClient(Scripted { n, _ -> reply(n, overrides, case = mapOf("" to "Ok", "chip_auth" to "aa_fresh")) }, canister).submitProof(7, proof)
        assertEquals(7L, v.requestId)
        assertArrayEquals(ByteArray(32) { 5 }, v.nullifier)
        assertEquals("UTO", v.nationality)
        assertEquals(18, v.ageOver)
        assertTrue(v.expiryChecked)
        assertEquals(123456L, v.verifiedAtNs)
        assertTrue("a test registry's result is flagged", v.isTestResult)

        val none = overrides + ("nationality" to CandidValue.Opt(null)) + ("age_over" to CandidValue.Opt(null)) + ("environment" to CandidValue.Text("production"))
        val plain = RegistryClient(Scripted { n, _ -> reply(n, none, case = mapOf("" to "Ok")) }, canister).submitProof(7, proof)
        assertNull(plain.nationality)
        assertNull(plain.ageOver)
        assertFalse(plain.isTestResult)
    }

    @Test
    fun aRefusalCarriesTheCanistersText() {
        val err = CandidValue.Variant(Candid.idHash("Err"), CandidValue.Text("request already answered"))
        for (call in listOf<(RegistryClient) -> Unit>({ it.submitProof(7, proof) }, { it.registerDocument(7, listOf(proof)) })) {
            val registry = Scripted { n, _ -> reply(n, value = err) }
            assertEquals("request already answered", assertThrows(RegistryRefusedException::class.java) { call(RegistryClient(registry, canister)) }.message)
        }
    }

    @Test
    fun theTreeAndTheTrustAnchorsAreDecoded() {
        val tree = RegistryClient(Scripted { n, _ -> reply(n, mapOf("size" to CandidValue.nat(9))) }, canister).documentTree()
        assertEquals(9L, tree.size)
        assertEquals(32, tree.root.size)
        assertEquals(2, tree.recentRoots.size)

        val leaves = RegistryClient(Scripted { n, _ -> reply(n) }, canister).leaves(0, 10)
        assertEquals(2, leaves.size)

        val entries = RegistryClient(Scripted { n, _ -> reply(n, mapOf("country" to CandidValue.Text("UTO"))) }, canister).cscaEntries(0, 10)
        assertEquals("UTO", entries[0].country)
        assertEquals(7L, entries[0].index)
        assertEquals(32, entries[0].leaf.size)

        val leaf = RegistryClient(Scripted { n, _ -> reply(n, case = mapOf("" to "Ok")) }, canister).registerDocument(7, listOf(proof))
        assertEquals(7L, leaf.index)
        assertEquals(32, leaf.root.size)
    }

    /**
     * The files come from the method the HTTP gateway reads them with, asked as the gateway asks: a query, a GET for
     * `/files/<file id>?chunk=<n>`. The app leaves out `certificate_version`, which the interface lets it.
     */
    @Test
    fun aChunkOfAFileIsAskedForAsTheGatewayAsksAndItsAnswerIsRead() {
        val chunk = ByteArray(5000) { (it * 7).toByte() }
        val answer = mapOf("status_code" to CandidValue.nat(200), "body" to CandidValue.Blob(chunk), "streaming_strategy" to CandidValue.Opt(null))
        val registry = Scripted { name, _ -> reply(name, answer) }
        val got = RegistryClient(registry, canister).fileChunk("reg_dg_sha256.json", 3)
        assertEquals(200, got.status)
        assertArrayEquals(chunk, got.body)

        val (kind, name, sent) = registry.calls.single()
        assertEquals("http_request", name)
        assertEquals("a query: sent as a replicated call the registry's door turns it away", "query", kind)
        assertTrue(method("http_request").isQuery)
        val request = did.record("HttpRequest")
        assertTrue("what the app leaves out is optional", request.fields.single { it.first == "certificate_version" }.second is DidType.Opt)
        val sentType = DidType.Rec(request.fields.filter { it.first != "certificate_version" })
        val expected = CandidValue.record(
            "method" to CandidValue.Text("GET"),
            "url" to CandidValue.Text("/files/reg_dg_sha256.json?chunk=3"),
            "headers" to CandidValue.Vec(emptyList()),
            "body" to CandidValue.Blob(ByteArray(0)),
        )
        assertEquals(codec.encode(listOf(sentType), listOf(expected)).toHex(), sent.toHex())

        // The canister's other answers: a status that is not 200 is passed on as it is, for the caller to refuse.
        val missing = mapOf("status_code" to CandidValue.nat(404), "body" to CandidValue.Blob("not uploaded yet".toByteArray()), "streaming_strategy" to CandidValue.Opt(null))
        assertEquals(404, RegistryClient(Scripted { n, _ -> reply(n, missing) }, canister).fileChunk("reg_dg_sha256.json", 0).status)
    }

    @Test
    fun theAppNeverCallsResult() {
        // result() is readable by the requester only. The app learns the outcome from the reply of submit_proof.
        assertTrue(did.methods.containsKey("result"))
        val sources = File(requireNotNull(System.getProperty("repo.root")), "app/core/src/main").walkTopDown().filter { it.extension == "kt" }
        assertTrue(sources.none { Regex("""(call|query)\(\s*canister,\s*"result"""").containsMatchIn(it.readText()) })
    }
}
