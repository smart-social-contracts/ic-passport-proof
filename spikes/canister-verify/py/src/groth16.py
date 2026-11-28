"""Groth16 (BN254) verification in pure Python on py_ecc's optimized_bn128 (the reference most Python projects use).
Input: the snarkjs-style JSON the bench harness sends (decimal affine coordinates)."""
import json

from py_ecc.optimized_bn128 import FQ, FQ2, FQ12, add, b, b2, curve_order, is_inf, is_on_curve, multiply, neg
from py_ecc.optimized_bn128.optimized_pairing import cast_point_to_fq12, final_exponentiate, miller_loop, twist


def g1(p):
    return (FQ(int(p[0])), FQ(int(p[1])), FQ.one())


def g2(p):
    return (FQ2([int(p[0][0]), int(p[0][1])]), FQ2([int(p[1][0]), int(p[1][1])]), FQ2.one())


def ml(q2, p1):
    return miller_loop(twist(q2), cast_point_to_fq12(p1), final_exponentiate=False)


def check_g1(p):
    if not is_on_curve(p, b):
        raise ValueError("G1 point not on curve")


def check_g2(p):
    if not is_on_curve(p, b2):
        raise ValueError("G2 point not on curve")
    if not is_inf(multiply(p, curve_order)):
        raise ValueError("G2 point not in subgroup")


def prepare(vk):
    """Once per circuit: parse the key and precompute e(alpha, beta)^-1 (stored with the key)."""
    alpha, beta = g1(vk["alpha"]), g2(vk["beta"])
    return {
        "gamma": g2(vk["gamma"]), "delta": g2(vk["delta"]), "ic": [g1(p) for p in vk["ic"]],
        "alpha_beta_inv": final_exponentiate(ml(beta, neg(alpha))),
    }


def verify(pvk, proof, pubs, timer=None):
    t = timer or (lambda name: None)
    a, bb, c = g1(proof["a"]), g2(proof["b"]), g1(proof["c"])
    check_g1(a); check_g1(c); check_g2(bb)
    t("parse_and_subgroup_checks")
    xs = [int(x) for x in pubs]
    if len(xs) + 1 != len(pvk["ic"]) or any(x >= curve_order for x in xs):
        raise ValueError("bad public inputs")
    acc = pvk["ic"][0]
    for x, p in zip(xs, pvk["ic"][1:]):
        acc = add(acc, multiply(p, x))
    t("public_input_msm")
    f = ml(bb, neg(a)) * ml(pvk["gamma"], acc) * ml(pvk["delta"], c)
    t("three_miller_loops")
    ok = final_exponentiate(f) == pvk["alpha_beta_inv"]
    t("final_exponentiation")
    return ok


def verify_json(text, timer=None):
    j = json.loads(text)
    pvk = prepare(j["vk"])
    if timer:
        timer("prepare_vk")
    return verify(pvk, j["proof"], j["pubs"], timer)
