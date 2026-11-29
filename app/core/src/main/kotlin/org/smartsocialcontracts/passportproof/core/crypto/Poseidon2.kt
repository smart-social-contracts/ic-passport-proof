package org.smartsocialcontracts.passportproof.core.crypto

import java.math.BigInteger

/**
 * Poseidon2 over the BN254 scalar field, as Noir and Barretenberg compute it. [hash] equals `Poseidon2::hash` of the
 * Noir library noir-lang/poseidon v0.3.0, which every circuit uses. A port of crypto-py/ipp_crypto/poseidon2.py, the
 * reference of this repository; Poseidon2Test checks it against the vectors Noir produced.
 */
object Poseidon2 {
    /** The BN254 scalar field modulus r: every circuit value ("field") is an integer in [0, r). */
    val FIELD_MODULUS = BigInteger("21888242871839275222246405745257275088548364400416034343698204186575808495617")

    private const val RATE = 3
    private val p = FIELD_MODULUS
    private val two = BigInteger.TWO
    private val four = BigInteger.valueOf(4)

    fun checkField(value: BigInteger): BigInteger {
        require(value.signum() >= 0 && value < p) { "Not a BN254 field element" }
        return value
    }

    /** The permutation of four field elements. */
    fun permutation(state: List<BigInteger>): List<BigInteger> {
        require(state.size == 4) { "The Poseidon2 state has four elements" }
        var s = external(state.map(::checkField))
        for (r in 0 until 4) s = fullRound(s, Poseidon2Constants.FIRST_FULL, r)
        for (constant in Poseidon2Constants.PARTIAL) {
            s = s.toMutableList().also { it[0] = pow5(it[0].add(constant)) }
            s = internal(s)
        }
        for (r in 0 until 4) s = fullRound(s, Poseidon2Constants.SECOND_FULL, r)
        return s
    }

    /**
     * Hashes the first [length] elements of [inputs] to one field element: a sponge with rate 3 and capacity 1, the
     * capacity starting at length * 2^64, so the length is part of the hash.
     */
    fun hash(inputs: List<BigInteger>, length: Int = inputs.size): BigInteger {
        require(length in 0..inputs.size) { "length is outside the inputs" }
        var state = listOf(BigInteger.ZERO, BigInteger.ZERO, BigInteger.ZERO, BigInteger.valueOf(length.toLong()).shiftLeft(64))
        var absorbed = 0
        for (element in inputs.subList(0, length)) {
            state = state.toMutableList().also { it[absorbed] = it[absorbed].add(checkField(element)).mod(p) }
            absorbed++
            if (absorbed == RATE) {
                state = permutation(state)
                absorbed = 0
            }
        }
        // A full last block was already permuted; an empty message is permuted once.
        if (absorbed != 0 || length == 0) state = permutation(state)
        return state[0]
    }

    fun hash(vararg inputs: BigInteger): BigInteger = hash(inputs.toList())

    /** The 4x4 matrix of the Poseidon2 paper, section 5.1, as its addition chain. */
    private fun external(s: List<BigInteger>): List<BigInteger> {
        val t0 = s[0].add(s[1])
        val t1 = s[2].add(s[3])
        val t2 = two.multiply(s[1]).add(t1)
        val t3 = two.multiply(s[3]).add(t0)
        val t4 = four.multiply(t1).add(t3)
        val t5 = four.multiply(t0).add(t2)
        return listOf(t3.add(t5).mod(p), t5.mod(p), t2.add(t4).mod(p), t4.mod(p))
    }

    private fun internal(s: List<BigInteger>): List<BigInteger> {
        val total = s[0].add(s[1]).add(s[2]).add(s[3])
        return List(4) { i -> s[i].multiply(Poseidon2Constants.INTERNAL_DIAGONAL[i]).add(total).mod(p) }
    }

    private fun fullRound(s: List<BigInteger>, constants: List<BigInteger>, round: Int): List<BigInteger> =
        external(List(4) { i -> pow5(s[i].add(constants[4 * round + i])) })

    private fun pow5(x: BigInteger): BigInteger {
        val x2 = x.multiply(x).mod(p)
        val x4 = x2.multiply(x2).mod(p)
        return x4.multiply(x).mod(p)
    }
}
