package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X9ECParameters
import java.math.BigInteger

/** An elliptic curve some circuit is written for. Read only with BouncyCastle's ASN.1 classes: the phone's own crypto lacks the Brainpool curves. */
class Curve(
    /** The part of a circuit id that names it: `p256`, `brainpoolp256r1`. */
    val id: String,
    /** For the user: `P-256`, `brainpoolP256r1`. */
    val title: String,
    val oid: String,
) {
    val parameters: X9ECParameters = ECNamedCurveTable.getByOID(ASN1ObjectIdentifier(oid))

    val order: BigInteger get() = parameters.n

    /** Bytes in a coordinate. */
    val size get() = (parameters.curve.fieldSize + 7) / 8

    /** True if [other], as a certificate spells it out, describes this curve: the same field, equation, base point, order and cofactor. */
    fun isSpelledOutBy(other: X9ECParameters) =
        // The base points are compared as bytes: BouncyCastle's own implementations of a named curve and of a spelled-out one are other classes.
        parameters.curve == other.curve && parameters.g.getEncoded(false).contentEquals(other.g.getEncoded(false)) &&
            parameters.n == other.n && parameters.h == other.h
}

object Curves {
    val ALL = listOf(
        Curve("p256", "P-256", "1.2.840.10045.3.1.7"),
        Curve("p384", "P-384", "1.3.132.0.34"),
        Curve("p521", "P-521", "1.3.132.0.35"),
        Curve("brainpoolp256r1", "brainpoolP256r1", "1.3.36.3.3.2.8.1.1.7"),
        Curve("brainpoolp384r1", "brainpoolP384r1", "1.3.36.3.3.2.8.1.1.11"),
        Curve("brainpoolp512r1", "brainpoolP512r1", "1.3.36.3.3.2.8.1.1.13"),
    )

    fun byOid(oid: String): Curve? = ALL.firstOrNull { it.oid == oid }

    fun spelledOutAs(parameters: X9ECParameters): Curve? = ALL.firstOrNull { it.isSpelledOutBy(parameters) }

    /** The curves whose points are [coordinateSize] bytes wide: the registry lists a CSCA's point as X || Y without naming the curve. */
    fun withCoordinateSize(coordinateSize: Int): List<Curve> = ALL.filter { it.size == coordinateSize }
}
