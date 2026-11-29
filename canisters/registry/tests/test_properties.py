"""Property tests (Hypothesis): binding and replay rejection.

1. A proof whose binding differs from the request's in any field, or whose other public inputs differ, is refused
   before the verifier runs, and the request is unchanged.
2. A model-based state machine creates requests, submits honest proofs, replays accepted proofs on other requests,
   sends garbage and lets time pass. Its oracle says exactly which submissions must be accepted; the invariants say a
   request is answered once, a (scope, nullifier) has one live answer, and attempts stay within the cap.
"""
import unittest

from hypothesis import HealthCheck, given, settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, precondition, rule

from ipp_registry import core, protocol as P
from tests import helpers as H

MASKS = [m for m in range(16)]
FIELDS = ("registry", "request_id", "nonce", "scope_id", "requester", "expires_at_ns", "query_hash")


def spec_strategy():
    return st.builds(
        lambda scope, mask, age, ttl: (scope, mask, age if mask & 2 else 0, ttl),
        st.text(min_size=1, max_size=40).filter(lambda s: 0 < len(s.encode()) <= 256),
        st.sampled_from(MASKS),
        st.integers(1, 150),
        st.integers(1, 24 * 3600),
    )


class BindingProperties(unittest.TestCase):
    @settings(max_examples=200, deadline=None, suppress_health_check=[HealthCheck.too_slow])
    @given(spec=spec_strategy(), requester=st.binary(min_size=1, max_size=29).filter(lambda b: b != b"\x04"),
           field=st.sampled_from(FIELDS), data=st.data())
    def test_any_changed_binding_field_is_refused(self, spec, requester, field, data):
        reg, env, ver, root = H.ready()
        ver.calls = 0
        scope, mask, age, ttl = spec
        rid = H.create(reg, caller=requester, scope=scope, mask=mask, min_age=age, ttl=ttl * H.SEC)
        i = reg.request_info(rid)
        f = {"registry": H.REGISTRY_ID, "request_id": rid, "nonce": i["nonce"],
             "scope_id": int.from_bytes(i["scope_id"], "big"), "requester": i["requester"],
             "expires_at_ns": i["expires_at_ns"], "query_hash": i["query_hash"]}
        new = {
            "registry": lambda: data.draw(st.binary(min_size=1, max_size=29)),
            "request_id": lambda: data.draw(st.integers(0, (1 << 64) - 1)),
            "nonce": lambda: data.draw(st.binary(min_size=32, max_size=32)),
            "scope_id": lambda: data.draw(st.integers(0, P.R - 1)),
            "requester": lambda: data.draw(st.binary(min_size=0, max_size=29)),
            "expires_at_ns": lambda: data.draw(st.integers(0, (1 << 64) - 1)),
            "query_hash": lambda: P.query_hash(data.draw(st.integers(0, 15)), data.draw(st.integers(0, 255))),
        }[field]
        if callable(new):
            new = new()
        if new == f[field]:
            return
        f[field] = new
        b = P.binding(f["registry"], f["request_id"], f["nonce"], f["scope_id"], f["requester"], f["expires_at_ns"],
                      f["query_hash"])
        hi, lo = P.binding_halves(b)
        nat = "NLD" if mask & 1 else None
        chip = 1 if mask & 8 else 0
        pis = H.request_inputs(i, root, H.word_seed("n"), chip, nat, binding_hi=hi, binding_lo=lo)
        r = H.submit(reg, ver, rid, H.request_proof(pis))
        self.assertEqual(r[0], "Err")
        self.assertIn("binding does not match", r[1])
        self.assertEqual(ver.calls, 0)
        self.assertEqual(reg.request_info(rid)["attempts"], 0)
        self.assertEqual(reg.request_info(rid)["status"], "Open")
        # and the honest proof still works
        pis = H.request_inputs(i, root, H.word_seed("n"), chip, nat)
        self.assertEqual(H.submit(reg, ver, rid, H.request_proof(pis))[0], "Ok")

    @settings(max_examples=200, deadline=None)
    @given(name=st.sampled_from(P.REQUEST_INPUTS), value=st.integers(0, P.R - 1))
    def test_any_changed_public_input_is_refused_or_harmless(self, name, value):
        reg, env, ver, root = H.ready()
        ver.calls = 0
        rid = H.create(reg, mask=2, min_age=18)
        i = reg.request_info(rid)
        honest = H.request_inputs(i, root, H.word_seed("n"))
        changed = H.request_inputs(i, root, H.word_seed("n"), **{name: value})
        r = H.submit(reg, ver, rid, H.request_proof(changed))
        if changed == honest:
            self.assertEqual(r[0], "Ok")
            return
        harmless = name == "nullifier" or (name == "current_date" and value in (20261128, 20261130)) or (
            name == "chip_auth" and value in (1, 2))
        if harmless:
            self.assertEqual(r[0], "Ok", r)  # the circuit decides these; any fresh value is a valid answer
        else:
            self.assertEqual(r[0], "Err", (name, value))
            self.assertEqual(ver.calls, 0)


class ReplayMachine(RuleBasedStateMachine):
    """Requesters x scopes x documents, with honest, replayed and garbage submissions."""

    REQUESTERS = (H.REQUESTER, H.OTHER)
    SCOPES = ("vote", "forum")
    DOCS = 3

    def __init__(self):
        super().__init__()
        self.reg, self.env, self.ver, self.root = H.ready()
        self.requests = []  # request ids
        self.accepted = []  # (rid, proof) of accepted submissions
        self.live = {}  # (scope_id, nullifier) -> (rid, rank): the model of the nullifier table
        self.answered = set()
        self.attempts = {}

    def nullifier(self, doc, scope_id):
        return P.field31(P.sha256(b"doc%d" % doc + scope_id))

    @rule(who=st.sampled_from(REQUESTERS), scope=st.sampled_from(SCOPES), aa=st.booleans(), ttl=st.integers(1, 600))
    def create(self, who, scope, aa, ttl):
        rid = H.create(self.reg, caller=who, scope=scope, mask=P.MASK_REQUIRE_AA if aa else 0, min_age=0,
                       ttl=ttl * H.SEC)
        self.requests.append(rid)
        self.attempts[rid] = 0

    def expect_accept(self, rid, i, nkey, rank, chip):
        if rid in self.answered or self.attempts[rid] >= core.MAX_ATTEMPTS:
            return False
        if self.env.now() > i["expires_at_ns"]:
            return False
        if i["mask"] & P.MASK_REQUIRE_AA and chip != 1:
            return False
        prior = self.live.get(nkey)
        return prior is None or rank > prior[1]

    @precondition(lambda self: self.requests)
    @rule(data=st.data(), doc=st.integers(0, DOCS - 1), chip=st.sampled_from([0, 1, 2]))
    def honest(self, data, doc, chip):
        rid = data.draw(st.sampled_from(self.requests))
        i = self.reg.request_info(rid)
        if i is None:
            return
        n = self.nullifier(doc, i["scope_id"])
        pis = H.request_inputs(i, self.root, n, chip)
        proof = H.request_proof(pis)
        nkey = (i["scope_id"], n)
        rank = P.CHIP_AUTH_RANK[chip]
        cheap_ok = self.expect_accept(rid, i, nkey, rank, chip)
        r = H.submit(self.reg, self.ver, rid, proof)
        assert (r[0] == "Ok") == cheap_ok, (r, cheap_ok)
        if r[0] == "Ok":
            self.attempts[rid] += 1
            self.answered.add(rid)
            self.accepted.append((rid, proof))
            self.live[nkey] = (rid, rank)

    @precondition(lambda self: self.accepted and self.requests)
    @rule(data=st.data())
    def replay(self, data):
        _, proof = data.draw(st.sampled_from(self.accepted))
        rid = data.draw(st.sampled_from(self.requests))
        r = H.submit(self.reg, self.ver, rid, proof)
        assert r[0] == "Err", r

    @precondition(lambda self: self.requests)
    @rule(data=st.data(), doc=st.integers(0, DOCS - 1))
    def garbage(self, data, doc):
        """Correct public inputs, a proof the verifier refuses: counts an attempt, never answers."""
        rid = data.draw(st.sampled_from(self.requests))
        i = self.reg.request_info(rid)
        if i is None:
            return
        n = self.nullifier(doc, i["scope_id"])
        chip = 1
        pis = H.request_inputs(i, self.root, n, chip)
        would_check = self.expect_accept(rid, i, (i["scope_id"], n), P.CHIP_AUTH_RANK[chip], chip)
        r = H.submit(self.reg, self.ver, rid, H.request_proof(pis, proof=b"garbage"))
        assert r[0] == "Err"
        if would_check:
            self.attempts[rid] += 1

    @rule(seconds=st.integers(1, 400))
    def wait(self, seconds):
        self.env.t += seconds * H.SEC

    @invariant()
    def answered_once_and_one_live_answer_per_nullifier(self):
        live = {}
        for rid in self.requests:
            res = self.reg.m.results.get(rid)
            if rid in self.answered:
                assert res is not None
            else:
                assert res is None
            if res is not None and res["superseded_by"] is None:
                key = (self.reg.m.requests.get(rid)["scope_id"], res["nullifier"])
                assert key not in live, "two live answers for one nullifier in one scope"
                live[key] = rid
        assert {k: v[0] for k, v in self.live.items()} == {(s, int.from_bytes(n, "big")): r
                                                          for (s, n), r in live.items()}

    @invariant()
    def attempts_capped(self):
        for rid in self.requests:
            i = self.reg.request_info(rid)
            assert i["attempts"] == self.attempts[rid] <= core.MAX_ATTEMPTS
            if i["attempts"] >= core.MAX_ATTEMPTS and rid not in self.answered:
                assert i["status"] == "Failed"
        assert self.reg.m.locks.len() == 0


ReplayMachine.TestCase.settings = settings(max_examples=150, stateful_step_count=40, deadline=None,
                                           suppress_health_check=[HealthCheck.too_slow])
TestReplay = ReplayMachine.TestCase


if __name__ == "__main__":
    unittest.main()
