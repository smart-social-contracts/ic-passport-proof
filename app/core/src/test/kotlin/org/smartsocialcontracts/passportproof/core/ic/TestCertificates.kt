package org.smartsocialcontracts.passportproof.core.ic

/** Builds certificates for agent tests. The signature is not real: tests use a verifier with a fake signature check. */
object TestCertificates {
    private fun leaf(value: ByteArray) = Cbor.Array(listOf(Cbor.UInt(3), Cbor.Bytes(value)))
    private fun labeled(label: ByteArray, subtree: Cbor) = Cbor.Array(listOf(Cbor.UInt(2), Cbor.Bytes(label), subtree))
    private fun fork(left: Cbor, right: Cbor) = Cbor.Array(listOf(Cbor.UInt(1), left, right))

    fun requestStatus(requestId: ByteArray, status: String, reply: ByteArray? = null, rejectCode: Long? = null, rejectMessage: String? = null): ByteArray {
        val fields = listOfNotNull(
            "status" to status.toByteArray(),
            reply?.let { "reply" to it },
            rejectCode?.let { "reject_code" to Leb128.encode(it) },
            rejectMessage?.let { "reject_message" to it.toByteArray() },
        ).sortedBy { it.first }
        val statusTree = fields.map { (name, value) -> labeled(name.toByteArray(), leaf(value)) }.reduce(::fork)
        val tree = fork(
            labeled("request_status".toByteArray(), labeled(requestId, statusTree)),
            labeled("time".toByteArray(), leaf(Leb128.encode(1_700_000_000_000_000_000L))),
        )
        val certificate = Cbor.Map(listOf(Cbor.Text("tree") to tree, Cbor.Text("signature") to Cbor.Bytes(ByteArray(48))))
        return CborCodec.encode(certificate)
    }

    fun callResponse(certificate: ByteArray): ByteArray = CborCodec.encode(
        Cbor.Map(listOf(Cbor.Text("status") to Cbor.Text("replied"), Cbor.Text("certificate") to Cbor.Bytes(certificate))),
    )

    fun readStateResponse(certificate: ByteArray): ByteArray =
        CborCodec.encode(Cbor.Map(listOf(Cbor.Text("certificate") to Cbor.Bytes(certificate))))
}
