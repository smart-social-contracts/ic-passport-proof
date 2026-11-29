"""The registry's rules on host CPython: request lifecycle, binding, replay, expiry, locks, takeover, governance,
registration and the cycle-drain limits. The PocketIC tests (canisters/pocketic_tests) repeat the important ones on
the real canister."""
import unittest

from ipp_crypto import csca, merkle
from ipp_registry import core, crypto_api, protocol as P
from ipp_registry.core import ApiError
from tests import helpers as H


class Base(unittest.TestCase):
    def setUp(self):
        self.reg, self.env, self.ver, self.root = H.ready()
        self.ver.calls = 0  # the setup registered a document

    def info(self, rid):
        return self.reg.request_info(rid)

    def proof_for(self, rid, nullifier=None, chip=0, nat=None, **override):
        info = self.info(rid)
        nul = nullifier if nullifier is not None else H.word_seed("nullifier-%d" % rid)
        pis = H.request_inputs(info, self.root, nul, chip, nat, **override)
        return H.request_proof(pis)

    def submit(self, rid, proof):
        return H.submit(self.reg, self.ver, rid, proof)

    def assertErr(self, r, fragment):
        self.assertEqual(r[0], "Err", r)
        self.assertIn(fragment, r[1])


class Requests(Base):
    def test_lifecycle(self):
        rid = H.create(self.reg, mask=P.MASK_AGE | P.MASK_NATIONALITY | P.MASK_NOT_EXPIRED, min_age=18)
        i = self.info(rid)
        self.assertEqual(i["status"], "Open")
        self.assertEqual(i["requester"], H.REQUESTER)
        self.assertEqual(i["registry"], H.REGISTRY_ID)
        sid = P.scope_id(H.REGISTRY_ID, H.REQUESTER, "age-check")
        self.assertEqual(i["scope_id"], P.u256be(sid))
        qh = P.query_hash(7, 18)
        self.assertEqual(i["query_hash"], qh)
        self.assertEqual(i["binding"], P.binding(H.REGISTRY_ID, rid, i["nonce"], sid, H.REQUESTER, i["expires_at_ns"], qh))
        self.assertEqual(i["aa_challenge"], i["binding"][:8])
        self.assertEqual(i["environment"], "test")
        self.assertIsNone(self.reg.result(H.REQUESTER, rid)["verified"])

        ok = self.submit(rid, self.proof_for(rid, nat="NLD"))
        self.assertEqual(ok[0], "Ok", ok)
        v = ok[1]
        self.assertEqual((v["nationality"], v["age_over"], v["expiry_checked"], v["chip_auth"]), ("NLD", 18, True, 0))
        self.assertEqual(v["environment"], "test")
        self.assertEqual(self.info(rid)["status"], "Verified")
        r = self.reg.result(H.REQUESTER, rid)
        self.assertEqual(r["status"], "Verified")
        self.assertEqual(r["verified"], v)
        # only the requester sees the result
        self.assertIsNone(self.reg.result(H.OTHER, rid))
        self.assertIsNone(self.reg.result(H.REQUESTER, 12345))

    def test_create_rejections(self):
        def bad(fragment, caller=H.REQUESTER, **spec):
            s = {"scope": "s", "mask": 2, "min_age": 18, "expires_at_ns": self.env.now() + 60 * H.SEC}
            s.update(spec)
            with self.assertRaisesRegex(ApiError, fragment):
                self.reg.begin_create_request(caller, s)

        bad("anonymous", caller=core.ANONYMOUS)
        bad("mask", mask=16)
        bad("min_age", mask=2, min_age=0)
        bad("min_age", mask=2, min_age=151)
        bad("min_age", mask=1, min_age=18)
        bad("expires", expires_at_ns=self.env.now())
        bad("expires", expires_at_ns=self.env.now() + core.MAX_TTL_NS + 1)
        bad("scope", scope="")
        bad("scope", scope="x" * 257)

    def test_ids_are_random_and_unique(self):
        ids = {H.create(self.reg, scope="s%d" % i) for i in range(20)}
        self.assertEqual(len(ids), 20)
        self.assertTrue(all(0 < i < 1 << 63 for i in ids))
        # a colliding seed moves on
        a = H.create(self.reg, rand=b"\x07" * 32)
        b = H.create(self.reg, rand=b"\x07" * 32)
        self.assertNotEqual(a, b)

    def test_rate_limit_per_requester(self):
        for i in range(core.REQ_RATE_MAX):
            H.create(self.reg, scope="s%d" % i)
        with self.assertRaisesRegex(ApiError, "rate limit"):
            H.create(self.reg)
        H.create(self.reg, caller=H.OTHER)  # others are not affected
        self.env.t += core.REQ_RATE_WINDOW_NS
        H.create(self.reg)

    def test_expiry(self):
        rid = H.create(self.reg, ttl=60 * H.SEC)
        proof = self.proof_for(rid)
        self.env.t += 61 * H.SEC
        self.assertEqual(self.info(rid)["status"], "Expired")
        self.assertErr(self.submit(rid, proof), "expired")

    def test_garbage_collection(self):
        old = H.create(self.reg, ttl=60 * H.SEC)
        self.env.t += core.RETENTION_NS + 61 * H.SEC
        H.create(self.reg)
        self.assertIsNone(self.info(old))

    def test_request_info_unknown(self):
        self.assertIsNone(self.info(1))
        self.assertIsNone(self.info(0))
        self.assertIsNone(self.info(1 << 64))


class Binding(Base):
    """A proof bound to anything but this request is refused, field by field (R4)."""

    def bound_to(self, rid, **change):
        i = self.info(rid)
        f = {"registry": H.REGISTRY_ID, "request_id": rid, "nonce": i["nonce"],
             "scope_id": int.from_bytes(i["scope_id"], "big"), "requester": i["requester"],
             "expires_at_ns": i["expires_at_ns"], "query_hash": i["query_hash"]}
        f.update(change)
        b = P.binding(f["registry"], f["request_id"], f["nonce"], f["scope_id"], f["requester"],
                      f["expires_at_ns"], f["query_hash"])
        hi, lo = P.binding_halves(b)
        return self.proof_for(rid, binding_hi=hi, binding_lo=lo)

    def test_each_field(self):
        rid = H.create(self.reg, mask=2, min_age=18)
        i = self.info(rid)
        changes = {
            "canister id": {"registry": b"\x00" * 9 + b"\x02"},
            "request id": {"request_id": rid + 1},
            "nonce": {"nonce": bytes(32)},
            "scope": {"scope_id": P.scope_id(H.REGISTRY_ID, H.REQUESTER, "other-scope")},
            "requester": {"requester": H.OTHER},
            "expiry": {"expires_at_ns": i["expires_at_ns"] + 1},
            "query": {"query_hash": P.query_hash(2, 21)},
        }
        for name, change in changes.items():
            self.assertErr(self.submit(rid, self.bound_to(rid, **change)), "binding does not match")
        self.assertEqual(self.ver.calls, 0, "refused before the verifier was called")
        self.assertEqual(self.info(rid)["attempts"], 0)
        self.assertEqual(self.submit(rid, self.bound_to(rid))[0], "Ok")

    def test_other_public_inputs(self):
        rid = H.create(self.reg, mask=2, min_age=18)
        cases = {
            "tree_root": {"tree_root": H.word_seed("unknown root")},
            "scope_id": {"scope_id": P.scope_id(H.REGISTRY_ID, H.REQUESTER, "other")},
            "mask": {"mask": 3},
            "min_age": {"min_age": 21},
            "current_date": {"current_date": 20261127},
            "chip_auth": {"chip_auth": 3},
            "nationality must be 0": {"nationality": H.nat_word("NLD")},
        }
        for name, ov in cases.items():
            r = self.submit(rid, self.proof_for(rid, **ov))
            self.assertEqual(r[0], "Err", name)
        self.assertErr(self.submit(rid, self.proof_for(rid, current_date=20261131)), "current_date")
        # at noon only today's date: a day early or late would move "age >= N" and "not expired" by a day
        self.assertErr(self.submit(rid, self.proof_for(rid, current_date=20261130)), "current_date")
        self.assertErr(self.submit(rid, self.proof_for(rid, current_date=20261128)), "current_date")
        self.assertEqual(self.ver.calls, 0)
        self.assertEqual(self.submit(rid, self.proof_for(rid, current_date=20261129))[0], "Ok")

    def test_date_grace_of_10_minutes_around_midnight(self):
        midnight = 1795910400 * H.SEC  # 2026-11-29T00:00:00Z
        ok = core.Registry.date_accepted
        cases = [  # (seconds after 2026-11-29T00:00Z, current_date, accepted)
            (0, 20261128, True), (599, 20261128, True), (600, 20261128, False), (300, 20261130, False),
            (300, 20261129, True), (43200, 20261129, True), (43200, 20261128, False), (43200, 20261130, False),
            (86400 - 601, 20261130, False), (86400 - 600, 20261130, True), (86399, 20261130, True),
            (86399, 20261128, False), (86400, 20261129, True), (86400, 20261130, True), (86400, 20261201, False),
        ]
        for secs, date, want in cases:
            self.assertEqual(ok(date, midnight + secs * H.SEC), want, (secs, date))
        # and through submit_proof, just after midnight
        self.env.t = midnight + 5 * 60 * H.SEC
        rid = H.create(self.reg)
        self.assertEqual(self.submit(rid, self.proof_for(rid, current_date=20261128))[0], "Ok")

    def test_malformed(self):
        rid = H.create(self.reg)
        good = self.proof_for(rid)
        for p in (dict(good, circuit_id="reg_dg_sha256"), dict(good, circuit_id="request-x"),
                  dict(good, proof=b""), dict(good, proof=b"\x00" * (P.MAX_PROOF_BYTES + 1)),
                  dict(good, public_inputs=good["public_inputs"][:-32]),
                  dict(good, public_inputs=good["public_inputs"] + bytes(32)),
                  dict(good, public_inputs=good["public_inputs"][:-1]),
                  dict(good, public_inputs=P.u256be(P.R) + good["public_inputs"][32:])):
            self.assertEqual(self.submit(rid, p)[0], "Err")
        self.assertErr(self.submit(1, good), "unknown request")
        self.assertErr(self.submit(1 << 64, good), "unknown request")

    def test_nationality_and_aa_requirements(self):
        rid = H.create(self.reg, mask=P.MASK_NATIONALITY, min_age=0)
        self.assertErr(self.submit(rid, self.proof_for(rid, nat=None)), "nationality")
        self.assertErr(self.submit(rid, self.proof_for(rid, nat="nl1")), "nationality")
        self.assertErr(self.submit(rid, self.proof_for(rid, nat="D<<")), "nationality")
        self.assertEqual(self.submit(rid, self.proof_for(rid, nat="DEU"))[1]["nationality"], "DEU")
        rid = H.create(self.reg, scope="aa", mask=P.MASK_REQUIRE_AA, min_age=0)
        self.assertErr(self.submit(rid, self.proof_for(rid, chip=0)), "Active Authentication")
        self.assertErr(self.submit(rid, self.proof_for(rid, chip=2)), "Active Authentication")
        self.assertEqual(self.submit(rid, self.proof_for(rid, chip=1))[1]["chip_auth"], 1)


class Replay(Base):
    def test_same_proof_twice(self):
        rid = H.create(self.reg)
        p = self.proof_for(rid)
        self.assertEqual(self.submit(rid, p)[0], "Ok")
        self.assertErr(self.submit(rid, p), "already been answered")

    def test_same_proof_on_another_request(self):
        a, b = H.create(self.reg), H.create(self.reg)
        p = self.proof_for(a)
        self.assertErr(self.submit(b, p), "binding does not match")
        self.assertEqual(self.submit(a, p)[0], "Ok")
        self.assertErr(self.submit(b, p), "binding does not match")

    def test_nullifier_reuse(self):
        a, b = H.create(self.reg), H.create(self.reg)
        n = H.word_seed("one document")
        self.assertEqual(self.submit(a, self.proof_for(a, nullifier=n))[0], "Ok")
        self.assertErr(self.submit(b, self.proof_for(b, nullifier=n)), "nullifier used")
        self.assertEqual(self.ver.calls, 1)
        # the same document in another scope is a different identifier space
        c = H.create(self.reg, scope="another-scope")
        self.assertEqual(self.submit(c, self.proof_for(c, nullifier=n))[0], "Ok")
        d = H.create(self.reg, caller=H.OTHER)  # same scope name, another requester: another scope_id
        self.assertEqual(self.submit(d, self.proof_for(d, nullifier=n))[0], "Ok")


class Locks(Base):
    def test_racing_submissions(self):
        rid = H.create(self.reg)
        p = self.proof_for(rid)
        t = self.reg.begin_submit(rid, p)  # the first is waiting for the verifier
        self.assertEqual(self.info(rid)["status"], "Verifying")
        with self.assertRaisesRegex(ApiError, "being verified"):
            self.reg.begin_submit(rid, p)
        v = self.reg.finish_submit(t, True, None)
        self.assertEqual(v["request_id"], rid)
        with self.assertRaisesRegex(ApiError, "already been answered"):
            self.reg.begin_submit(rid, p)

    def test_racing_same_nullifier_on_two_requests(self):
        a, b = H.create(self.reg), H.create(self.reg)
        n = H.word_seed("doc")
        ta = self.reg.begin_submit(a, self.proof_for(a, nullifier=n))
        with self.assertRaisesRegex(ApiError, "nullifier is being verified"):
            self.reg.begin_submit(b, self.proof_for(b, nullifier=n))
        self.reg.finish_submit(ta, True, None)
        with self.assertRaisesRegex(ApiError, "nullifier used"):
            self.reg.begin_submit(b, self.proof_for(b, nullifier=n))

    def test_rollback_when_the_verifier_fails(self):
        rid = H.create(self.reg)
        p = self.proof_for(rid)
        self.ver.fail_next = RuntimeError("trap")
        self.assertErr(self.submit(rid, p), "verifier call failed")
        i = self.info(rid)
        self.assertEqual((i["status"], i["attempts"]), ("Open", 1))
        self.assertEqual(self.reg.m.locks.len(), 0)
        self.assertEqual(self.submit(rid, p)[0], "Ok")

    def test_abort_restores(self):
        rid = H.create(self.reg)
        t = self.reg.begin_submit(rid, self.proof_for(rid))
        self.reg.abort_submit(t, "internal error")
        self.assertEqual(self.info(rid)["status"], "Open")
        self.assertEqual(self.reg.m.locks.len(), 0)

    def test_stale_verifying_lock_is_taken_over_after_5_minutes(self):
        rid = H.create(self.reg, ttl=3600 * H.SEC)
        p = self.proof_for(rid)
        stuck = self.reg.begin_submit(rid, p)  # as if the registry trapped after the verifier answered
        self.env.t += core.STALE_LOCK_NS - H.SEC
        with self.assertRaisesRegex(ApiError, "being verified"):
            self.reg.begin_submit(rid, p)
        self.env.t += 2 * H.SEC
        fresh = self.reg.begin_submit(rid, p)
        self.assertEqual(self.info(rid)["attempts"], 2)
        # the abandoned attempt's late answer is refused and changes nothing
        with self.assertRaisesRegex(ApiError, "abandoned"):
            self.reg.finish_submit(stuck, True, None)
        self.reg.abort_submit(stuck, "late")
        self.assertEqual(self.info(rid)["status"], "Verifying")
        v = self.reg.finish_submit(fresh, True, None)
        self.assertEqual(v["request_id"], rid)
        self.assertEqual(self.reg.m.locks.len(), 0)

    def test_stale_nullifier_lock_of_another_request(self):
        a, b = H.create(self.reg, ttl=3600 * H.SEC), H.create(self.reg, ttl=3600 * H.SEC)
        n = H.word_seed("doc")
        stuck = self.reg.begin_submit(a, self.proof_for(a, nullifier=n))
        with self.assertRaisesRegex(ApiError, "nullifier is being verified"):
            self.reg.begin_submit(b, self.proof_for(b, nullifier=n))
        self.env.t += core.STALE_LOCK_NS + H.SEC
        tb = self.reg.begin_submit(b, self.proof_for(b, nullifier=n))
        self.reg.finish_submit(tb, True, None)
        # a's late answer meets the used nullifier and reopens a; one answer for the document
        with self.assertRaisesRegex(ApiError, "nullifier used"):
            self.reg.finish_submit(stuck, True, None)
        self.assertEqual(self.info(a)["status"], "Open")
        self.assertEqual(self.reg.m.locks.len(), 0)

    def test_attempt_cap_fails_the_request(self):
        rid = H.create(self.reg)
        garbage = dict(self.proof_for(rid), proof=b"\x00" * 100)
        for k in range(core.MAX_ATTEMPTS):
            r = self.submit(rid, garbage)
            self.assertErr(r, "rejected by the verifier")
        self.assertIn("has failed", r[1])
        self.assertEqual(self.info(rid)["status"], "Failed")
        self.assertErr(self.submit(rid, self.proof_for(rid)), "failed")
        self.assertEqual(self.ver.calls, core.MAX_ATTEMPTS)


class Takeover(Base):
    def test_aa_fresh_takes_over(self):
        n = H.word_seed("copied document")
        a, b, c, d = (H.create(self.reg) for _ in range(4))
        self.assertEqual(self.submit(a, self.proof_for(a, nullifier=n, chip=0))[0], "Ok")
        self.assertErr(self.submit(b, self.proof_for(b, nullifier=n, chip=2)), "nullifier used")  # same rank
        r = self.submit(c, self.proof_for(c, nullifier=n, chip=1))
        self.assertEqual(r[0], "Ok")
        ra = self.reg.result(H.REQUESTER, a)
        self.assertEqual((ra["status"], ra["superseded_by"]), ("Superseded", c))
        self.assertEqual(self.reg.result(H.REQUESTER, c)["status"], "Verified")
        self.assertErr(self.submit(d, self.proof_for(d, nullifier=n, chip=1)), "nullifier used")
        self.assertErr(self.submit(d, self.proof_for(d, nullifier=n, chip=0)), "nullifier used")

    def test_skipped_then_fresh(self):
        n = H.word_seed("doc")
        a, b = H.create(self.reg), H.create(self.reg)
        self.assertEqual(self.submit(a, self.proof_for(a, nullifier=n, chip=2))[0], "Ok")
        self.assertEqual(self.submit(b, self.proof_for(b, nullifier=n, chip=1))[0], "Ok")
        self.assertEqual(self.reg.result(H.REQUESTER, a)["superseded_by"], b)


class Registration(unittest.TestCase):
    def setUp(self):
        self.reg, self.env = H.new_registry()
        self.ver = H.MockVerifier()
        self.croot = H.with_anchor(self.reg)

    def new_request(self):
        return H.create(self.reg, caller=H.REGISTRAR)

    def reg_doc(self, leaf, **kw):
        return H.register(self.reg, self.ver, H.registration_proofs(kw.pop("root", self.croot), leaf, **kw))

    def test_append(self):
        leaves = []
        for i in range(5):
            leaf = H.word_seed("leaf%d" % i)
            r = self.reg_doc(leaf)
            self.assertEqual(r[0], "Ok", r)
            leaves.append(leaf)
            self.assertEqual(r[1]["index"], i)
            self.assertEqual(int.from_bytes(r[1]["root"], "big"), merkle.root(leaves, 24))
        t = self.reg.document_tree()
        self.assertEqual(t["size"], 5)
        self.assertEqual(t["recent_roots"][-1], t["root"])
        self.assertEqual(self.reg.leaves(1, 2), [P.u256be(x) for x in leaves[1:3]])

    def test_cheap_rejections_do_not_call_the_verifier(self):
        leaf = H.word_seed("l")
        proofs = H.registration_proofs(self.croot, leaf)
        cases = [
            ("takes 3 proofs", proofs[:2]),
            ("expected a reg_sod_", [proofs[0], proofs[0], proofs[2]]),
            ("csca_root", H.registration_proofs(H.word_seed("not a root"), leaf)),
            ("comm_1", H.registration_proofs(self.croot, leaf, comm_1b=5)),
            ("comm_2", H.registration_proofs(self.croot, leaf, comm_2b=5)),
            ("empty value", H.registration_proofs(self.croot, 0)),
            ("public inputs", [proofs[0], dict(proofs[1], public_inputs=proofs[1]["public_inputs"][:-1]), proofs[2]]),
        ]
        for fragment, ps in cases:
            r = H.register(self.reg, self.ver, ps)
            self.assertEqual(r[0], "Err")
            self.assertIn(fragment, r[1])
        self.assertEqual(self.ver.calls, 0)
        self.assertEqual(self.reg.registration_tokens(), core.REG_BUCKET)

    def test_duplicate_and_pending_leaf(self):
        leaf = H.word_seed("dup")
        t = self.reg.begin_register(self.new_request(), H.registration_proofs(self.croot, leaf))
        with self.assertRaisesRegex(ApiError, "being registered"):
            self.reg.begin_register(self.new_request(), H.registration_proofs(self.croot, leaf))
        self.reg.finish_register(t, None)
        r = self.reg_doc(leaf)
        self.assertIn("already in the document tree", r[1])

    def test_failed_registrations_drain_a_shared_token_bucket(self):
        for i in range(core.REG_BUCKET):
            ps = H.registration_proofs(self.croot, H.word_seed("bad%d" % i))
            ps[0]["proof"] = b"garbage"
            r = H.register(self.reg, self.ver, ps)
            self.assertIn("rejected by the verifier", r[1])
        self.assertEqual(self.ver.calls, core.REG_BUCKET, "a garbage registration costs one verification")
        r = self.reg_doc(H.word_seed("good"))
        self.assertIn("rate-limited", r[1])
        self.assertIn("retry in 12 s", r[1])
        self.assertEqual(self.ver.calls, core.REG_BUCKET)
        self.env.t += core.REG_REFILL_NS  # one token back
        self.assertEqual(self.reg_doc(H.word_seed("good"))[0], "Ok")
        self.assertEqual(self.reg_doc(H.word_seed("good2"))[0], "Ok", "a success gives its token back")
        ps = H.registration_proofs(self.croot, H.word_seed("bad-again"))
        ps[0]["proof"] = b"garbage"
        H.register(self.reg, self.ver, ps)
        self.assertIn("rate-limited", self.reg_doc(H.word_seed("good3"))[1])
        self.env.t += 60 * H.SEC  # 5 per minute
        self.assertAlmostEqual(self.reg.registration_tokens(), 5)

    def test_later_failures_cost_more_tokens(self):
        ps = H.registration_proofs(self.croot, H.word_seed("bad"))
        ps[2]["proof"] = b"garbage"  # the first two verify
        r = H.register(self.reg, self.ver, ps)
        self.assertIn("proof 3", r[1])
        self.assertEqual(self.ver.calls, 3)
        self.assertAlmostEqual(self.reg.registration_tokens(), core.REG_BUCKET - 3)

    def test_successes_do_not_count(self):
        for i in range(core.REG_BUCKET + 5):
            self.assertEqual(self.reg_doc(H.word_seed("ok%d" % i))[0], "Ok")
        self.assertAlmostEqual(self.reg.registration_tokens(), core.REG_BUCKET)

    def test_in_flight_registrations_count(self):
        ts = [self.reg.begin_register(self.new_request(), H.registration_proofs(self.croot, H.word_seed("f%d" % i)))
              for i in range(core.REG_BUCKET)]
        with self.assertRaisesRegex(ApiError, "rate-limited"):
            self.reg.begin_register(self.new_request(), H.registration_proofs(self.croot, H.word_seed("one more")))
        for t in ts:
            self.reg.finish_register(t, None)
        self.reg.begin_register(self.new_request(), H.registration_proofs(self.croot, H.word_seed("one more")))

    def test_anchor_removed_during_verification(self):
        t = self.reg.begin_register(self.new_request(), H.registration_proofs(self.croot, H.word_seed("x")))
        sha = self.reg.trust_anchors(0, 10)[0]["cert_sha256"].hex()
        pid = self.reg.propose_update(H.CONTROLLER, H.proposal_text(
            add=[(H.synthetic_cert("UT", 9), "UT", "synthetic")], remove=[(sha, "revoked")]))
        self.reg.apply_update(H.CONTROLLER, pid)
        with self.assertRaisesRegex(ApiError, "trust anchors changed"):
            self.reg.finish_register(t, None)
        self.assertEqual(self.reg.document_tree()["size"], 0)


class Allowlist(unittest.TestCase):
    """Who may create requests (protocol section 8)."""

    def kinds(self, reg):
        return [e["kind"] for e in reg.change_log(0, 100)]

    def test_a_registry_installed_without_requesters_is_closed(self):
        reg, env = H.new_registry(requesters=())
        self.assertEqual(reg.requesters(), [])
        with self.assertRaisesRegex(ApiError, "not an allowed requester"):
            H.create(reg)
        self.assertEqual(reg.m.rates.len(), 0, "a refused call changes nothing")
        H.allow(reg, H.REQUESTER)
        H.create(reg)

    def test_the_installers_list_is_allowed_and_logged(self):
        reg, env = H.new_registry(requesters=(H.OTHER, H.REQUESTER))
        self.assertEqual(sorted(reg.requesters()), [H.REQUESTER, H.OTHER])
        log = reg.change_log(0, 100)
        self.assertEqual([e["kind"] for e in log], ["init", "requester_add", "requester_add"])
        self.assertEqual([e["by"] for e in log], [H.CONTROLLER] * 3)
        self.assertEqual(log[1]["summary"], "requester %s added" % P.principal_text(H.OTHER))
        self.assertIn("2 requesters", log[0]["summary"])
        for who in (H.REQUESTER, H.OTHER):
            H.create(reg, caller=who)

    def test_a_requester_that_is_not_listed_is_refused(self):
        reg, env = H.new_registry()
        with self.assertRaisesRegex(ApiError, P.principal_text(H.STRANGER)):
            H.create(reg, caller=H.STRANGER)
        with self.assertRaisesRegex(ApiError, "anonymous"):
            H.create(reg, caller=core.ANONYMOUS)

    def test_add_and_remove_are_controller_only_and_logged(self):
        reg, env = H.new_registry(requesters=())
        for who in (H.STRANGER, H.REQUESTER):
            with self.assertRaisesRegex(ApiError, "not authorised"):
                reg.add_requester(who, H.STRANGER)
        self.assertEqual(reg.requesters(), [])
        env.t += 5 * H.SEC
        added = reg.add_requester(H.CONTROLLER, H.STRANGER)
        self.assertEqual((added["kind"], added["by"], added["at"]), ("requester_add", H.CONTROLLER, env.now()))
        self.assertEqual(added["summary"], "requester %s added" % P.principal_text(H.STRANGER))
        self.assertEqual(reg.requesters(), [H.STRANGER])
        H.create(reg, caller=H.STRANGER)
        with self.assertRaisesRegex(ApiError, "not authorised"):
            reg.remove_requester(H.STRANGER, H.STRANGER)
        removed = reg.remove_requester(H.CONTROLLER, H.STRANGER)
        self.assertEqual((removed["kind"], removed["by"]), ("requester_remove", H.CONTROLLER))
        self.assertEqual(reg.requesters(), [])
        with self.assertRaisesRegex(ApiError, "not an allowed requester"):
            H.create(reg, caller=H.STRANGER)
        self.assertEqual(self.kinds(reg), ["init", "requester_add", "requester_remove"])
        self.assertEqual(reg.change_log(1, 2), [added, removed])

    def test_changes_that_change_nothing_are_refused_and_not_logged(self):
        reg, env = H.new_registry(requesters=(H.REQUESTER,))
        with self.assertRaisesRegex(ApiError, "already an allowed"):
            reg.add_requester(H.CONTROLLER, H.REQUESTER)
        with self.assertRaisesRegex(ApiError, "is not an allowed"):
            reg.remove_requester(H.CONTROLLER, H.STRANGER)
        for bad in (core.ANONYMOUS, b""):
            with self.assertRaisesRegex(ApiError, "anonymous"):
                reg.add_requester(H.CONTROLLER, bad)
        self.assertEqual(self.kinds(reg), ["init", "requester_add"])

    def test_the_list_is_bounded(self):
        many = [i.to_bytes(4, "big") + b"\x07" * 25 for i in range(core.MAX_REQUESTERS)]
        reg, env = H.new_registry(requesters=many)
        self.assertEqual(len(reg.requesters()), core.MAX_REQUESTERS)
        with self.assertRaisesRegex(ApiError, "at most"):
            reg.add_requester(H.CONTROLLER, H.STRANGER)
        with self.assertRaisesRegex(ApiError, "at most"):
            H.new_registry(requesters=many + [H.STRANGER])

    def test_an_upgrade_keeps_the_list(self):
        reg, env = H.new_registry()
        reg.on_upgrade(H.CONTROLLER)
        self.assertEqual(sorted(reg.requesters()), sorted([H.REQUESTER, H.OTHER, H.REGISTRAR]))
        self.assertIn("3 requesters kept", reg.change_log(0, 100)[-1]["summary"])


class RequestGate(Base):
    """register_document and submit_proof need an open request of an allowed requester."""

    def register(self, rid, leaf="gate-leaf"):
        ps = H.registration_proofs(int.from_bytes(self.reg.csca_root(), "big"), H.word_seed(leaf))
        return H.register(self.reg, self.ver, ps, rid=rid)

    def test_registration_names_an_open_request(self):
        self.assertErr(self.register(12345), "unknown request")
        self.assertErr(self.register(0), "unknown request")
        rid = H.create(self.reg)
        self.assertEqual(self.register(rid)[0], "Ok")
        self.assertEqual(self.reg.request_info(rid)["status"], "Open", "registering does not touch the request")

    def test_an_expired_answered_or_failed_request_takes_no_registration(self):
        expired = H.create(self.reg, ttl=60 * H.SEC)
        answered = H.create(self.reg, scope="answered")
        self.assertEqual(self.submit(answered, self.proof_for(answered))[0], "Ok")
        failed = H.create(self.reg, scope="failed")
        bad = self.proof_for(failed)
        bad["proof"] = b"garbage"
        for _ in range(core.MAX_ATTEMPTS):
            self.submit(failed, bad)
        self.env.t += 61 * H.SEC
        self.ver.calls = 0
        self.assertErr(self.register(expired), "Expired")
        self.assertErr(self.register(answered), "Verified")
        self.assertErr(self.register(failed), "Failed")
        self.assertEqual(self.ver.calls, 0)
        self.assertEqual(self.reg.registration_tokens(), core.REG_BUCKET)

    def test_a_registration_in_flight_counts(self):
        rid = H.create(self.reg)
        proofs = H.registration_proofs(int.from_bytes(self.reg.csca_root(), "big"), H.word_seed("gate-leaf"))
        t = self.reg.begin_register(rid, proofs)
        self.assertEqual(self.reg.m.requests.get(rid)["registrations"], 1)
        self.reg.finish_register(t, None)

    def test_a_request_takes_three_registrations_and_a_failed_one_counts(self):
        self.assertEqual(core.MAX_REGISTRATIONS_PER_REQUEST, 3)
        rid = H.create(self.reg)
        bad = H.registration_proofs(int.from_bytes(self.reg.csca_root(), "big"), H.word_seed("bad"))
        bad[0]["proof"] = b"garbage"
        self.assertErr(H.register(self.reg, self.ver, bad, rid=rid), "rejected by the verifier")
        self.assertEqual(self.register(rid, "first")[0], "Ok")
        self.assertEqual(self.register(rid, "second")[0], "Ok")
        calls = self.ver.calls
        tokens = self.reg.registration_tokens()
        self.assertErr(self.register(rid, "fourth"), "3 registrations")
        self.assertEqual(self.ver.calls, calls, "refused before the verifier ran")
        self.assertEqual(self.reg.registration_tokens(), tokens)
        self.assertEqual(self.reg.document_tree()["size"], 3, "the setup's document and two more")
        # another request has its own three
        self.assertEqual(self.register(H.create(self.reg, scope="another"), "fourth")[0], "Ok")

    def test_a_refusal_before_the_verifier_does_not_count(self):
        rid = H.create(self.reg)
        root = int.from_bytes(self.reg.csca_root(), "big")
        short = H.registration_proofs(root, H.word_seed("short"))[:2]
        for _ in range(5):
            self.assertErr(H.register(self.reg, self.ver, short, rid=rid), "takes 3 proofs")
        in_tree = H.registration_proofs(root, H.word_seed("leaf-0"))
        self.assertErr(H.register(self.reg, self.ver, in_tree, rid=rid), "already in the document tree")
        self.assertNotIn("registrations", self.reg.m.requests.get(rid))
        for i in range(3):
            self.assertEqual(self.register(rid, "doc%d" % i)[0], "Ok")

    def test_a_request_stored_before_the_count_existed_has_all_three(self):
        rid = H.create(self.reg)
        req = self.reg.m.requests.get(rid)
        req.pop("registrations", None)
        self.reg.m.requests.insert(rid, req)
        for i in range(3):
            self.assertEqual(self.register(rid, "old%d" % i)[0], "Ok")

    def test_removing_the_requester_stops_its_open_requests(self):
        rid = H.create(self.reg)
        other = H.create(self.reg, caller=H.OTHER, scope="theirs")
        done = H.create(self.reg, scope="done")
        self.assertEqual(self.submit(done, self.proof_for(done))[0], "Ok")
        self.reg.remove_requester(H.CONTROLLER, H.REQUESTER)
        self.ver.calls = 0
        self.assertErr(self.register(rid), "no longer allowed")
        self.assertErr(self.submit(rid, self.proof_for(rid)), "no longer allowed")
        self.assertEqual(self.ver.calls, 0, "no cycles are spent on it")
        self.assertEqual(self.reg.request_info(rid)["attempts"], 0)
        # others are not affected, and what was already answered stays readable by its requester
        self.assertEqual(self.register(other)[0], "Ok")
        self.assertEqual(self.reg.result(H.REQUESTER, done)["status"], "Verified")
        self.assertEqual(self.reg.request_info(rid)["status"], "Open")
        # adding the requester again brings the open request back to life
        self.reg.add_requester(H.CONTROLLER, H.REQUESTER)
        self.assertEqual(self.register(rid, "after re-adding")[0], "Ok")
        self.assertEqual(self.submit(rid, self.proof_for(rid))[0], "Ok")

    def test_the_cheap_check_inspect_message_uses(self):
        rid = H.create(self.reg)
        self.assertEqual(self.reg.check_registration_request(rid)["id"], rid)
        self.reg.remove_requester(H.CONTROLLER, H.REQUESTER)
        with self.assertRaisesRegex(ApiError, "no longer allowed"):
            self.reg.check_registration_request(rid)
        with self.assertRaisesRegex(ApiError, "unknown"):
            self.reg.check_registration_request(1 << 63)


class Governance(unittest.TestCase):
    def setUp(self):
        self.reg, self.env = H.new_registry(requesters=())  # the log starts with "init" alone

    def kinds(self):
        return [e["kind"] for e in self.reg.change_log(0, 100)]

    def test_controller_only_and_logged(self):
        t = H.proposal_text(add=[(H.synthetic_cert("UT"), "UT", "synthetic")])
        with self.assertRaisesRegex(ApiError, "not authorised"):
            self.reg.propose_update(H.OTHER, t)
        self.assertEqual(self.kinds(), ["init"])
        pid = self.reg.propose_update(H.CONTROLLER, t)
        with self.assertRaisesRegex(ApiError, "not authorised"):
            self.reg.apply_update(H.OTHER, pid)
        self.assertEqual(self.reg.proposal(pid)["status"], "pending")
        e = self.reg.apply_update(H.CONTROLLER, pid)
        self.assertEqual(self.kinds(), ["init", "propose", "csca_update"])
        log = self.reg.change_log(0, 100)
        self.assertEqual([x["seq"] for x in log], [0, 1, 2])
        self.assertEqual(e["proposal_sha256"], P.sha256(t.encode()))
        self.assertEqual(log[2]["by"], H.CONTROLLER)
        self.assertEqual(self.reg.proposal(pid)["status"], "applied")
        with self.assertRaisesRegex(ApiError, "applied"):
            self.reg.apply_update(H.CONTROLLER, pid)
        with self.assertRaisesRegex(ApiError, "unknown"):
            self.reg.apply_update(H.CONTROLLER, 99)
        self.assertEqual(self.reg.change_log(1, 1), [log[1]])

    def test_anchor_storage_and_roots(self):
        d1, d2 = H.synthetic_cert("UT", 1), H.synthetic_cert("DE", 2, kind="ec")
        self.assertEqual(self.reg.csca_roots(), [])
        H.with_anchor(self.reg, d1, "UT")
        r1 = self.reg.csca_root()
        H.with_anchor(self.reg, d2, "DE")
        r2 = self.reg.csca_root()
        self.assertEqual(self.reg.csca_roots(), [r1, r2])  # additions keep older roots
        anchors = self.reg.trust_anchors(0, 10)
        self.assertEqual(sorted((a["country"], a["issuing_states"]) for a in anchors), [("DE", ["DEU"]), ("UT", ["UTO"])])
        a = [x for x in anchors if x["country"] == "UT"][0]
        self.assertEqual(a["der"], d1)
        self.assertEqual(a["source"], "synthetic")
        self.assertEqual(a["cert_sha256"], P.sha256(d1))
        leaves = self.reg.csca_leaves()
        self.assertEqual(int.from_bytes(r2, "big"),
                         crypto_api.csca_tree_root([int.from_bytes(x, "big") for x in leaves]))
        # removal: only the new root is accepted afterwards
        pid = self.reg.propose_update(H.CONTROLLER, H.proposal_text(remove=[(H.cert_sha(d1), "revoked")]))
        self.reg.apply_update(H.CONTROLLER, pid)
        self.assertEqual(len(self.reg.csca_roots()), 1)
        self.assertNotIn(r1, self.reg.csca_roots())
        self.assertEqual(len(self.reg.trust_anchors(0, 10)), 1)

    def test_csca_entries_rebuild_the_tree(self):
        n = H.synthetic_rsa_modulus(b"entries", 4096)
        rsa = H.synthetic_cert("DE", 1, key=n)
        ec = H.synthetic_cert("NL", 2, kind="ec")
        H.with_anchor(self.reg, rsa, "DE")
        H.with_anchor(self.reg, ec, "NL")
        entries = self.reg.csca_entries(0, 100)
        self.assertEqual([e["index"] for e in entries], [0, 1])
        by_country = {e["country"]: e for e in entries}
        self.assertEqual(set(by_country), {"DEU", "NLD"})
        self.assertEqual(by_country["DEU"]["public_key"], n.to_bytes(512, "big"))
        self.assertEqual(len(by_country["NLD"]["public_key"]), 64)
        self.assertEqual(by_country["DEU"]["not_after"], 2082758400)  # 2036-01-01T00:00:00Z
        self.assertEqual(by_country["DEU"]["fingerprint"], P.u256be(csca.csca_fingerprint(rsa)))
        for e in entries:  # the phone's computation, with ipp_crypto alone
            leaf = csca.csca_leaf(e["country"], e["public_key"], e["not_after"], int.from_bytes(e["fingerprint"], "big"))
            self.assertEqual(P.u256be(leaf), e["leaf"])
        self.assertEqual([e["country"] for e in entries], ["DEU", "NLD"], "in the order they were added")
        leaves = [int.from_bytes(e["leaf"], "big") for e in entries]
        self.assertEqual(P.u256be(csca.csca_root(leaves)), self.reg.csca_root())
        self.assertEqual(self.reg.csca_leaves(), [e["leaf"] for e in entries])
        self.assertEqual(self.reg.csca_entries(1, 5), entries[1:])

    def test_instruction_budget(self):
        t = H.proposal_text(add=[(H.synthetic_cert("UT", i), "UT", "synthetic") for i in range(3)])
        old = core.INSTRUCTION_BUDGET
        try:
            core.INSTRUCTION_BUDGET = core.COST_PROPOSE_BASE + core.COST_PER_PROPOSAL_BYTE * len(t) + 1
            with self.assertRaisesRegex(ApiError, "split it into smaller proposals"):
                self.reg.propose_update(H.CONTROLLER, t)
            core.INSTRUCTION_BUDGET = old
            pid = self.reg.propose_update(H.CONTROLLER, t)
            core.INSTRUCTION_BUDGET = core.COST_APPLY_BASE + core.COST_PER_CSCA_LEAF * 2
            with self.assertRaisesRegex(ApiError, "applying this proposal"):
                self.reg.apply_update(H.CONTROLLER, pid)
        finally:
            core.INSTRUCTION_BUDGET = old
        self.assertEqual(self.reg.proposal(pid)["status"], "pending")
        self.reg.apply_update(H.CONTROLLER, pid)

    def test_more_than_150_certificates_refused(self):
        t = H.proposal_text(add=[(H.synthetic_cert("UT", i, kind="ec"), "UT", "synthetic") for i in range(151)])
        with self.assertRaisesRegex(ApiError, "at most 64 sources, 150 add"):
            self.reg.propose_update(H.CONTROLLER, t)

    def test_real_bootstrap_proposal_must_be_split(self):
        import os
        path = os.environ.get("IPP_BOOTSTRAP_PROPOSAL", "")
        if not os.path.exists(path):
            self.skipTest("set IPP_BOOTSTRAP_PROPOSAL to a full tools/csca-update bootstrap proposal")
        with open(path) as f:
            text = f.read()
        with self.assertRaisesRegex(ApiError, "split it into smaller proposals"):
            self.reg.propose_update(H.CONTROLLER, text)

    def test_order_is_add_order_and_removal_compacts(self):
        certs = [H.synthetic_cert("UT", 10 + i, kind="ec") for i in range(4)]
        pid = self.reg.propose_update(H.CONTROLLER, H.proposal_text(add=[(c, "UT", "synthetic") for c in certs[:3]]))
        self.reg.apply_update(H.CONTROLLER, pid)
        H.with_anchor(self.reg, certs[3])
        fp = lambda c: P.u256be(csca.csca_fingerprint(c))
        self.assertEqual([e["fingerprint"] for e in self.reg.csca_entries(0, 10)], [fp(c) for c in certs])
        pid = self.reg.propose_update(H.CONTROLLER, H.proposal_text(remove=[(H.cert_sha(certs[1]), "gone")]))
        self.reg.apply_update(H.CONTROLLER, pid)
        entries = self.reg.csca_entries(0, 10)
        self.assertEqual([e["fingerprint"] for e in entries], [fp(certs[i]) for i in (0, 2, 3)])
        self.assertEqual([e["index"] for e in entries], [0, 1, 2])
        self.assertEqual(self.reg.csca_root(), P.u256be(csca.csca_root([int.from_bytes(e["leaf"], "big") for e in entries])))

    def test_rsa_exponent_other_than_3_or_65537_refused(self):
        t = H.proposal_text(add=[(H.synthetic_cert("UT", 77, exponent=17), "UT", "synthetic")])
        with self.assertRaisesRegex(ApiError, "RSA exponent is 17; the CSCA circuits support only 3 and 65537"):
            self.reg.propose_update(H.CONTROLLER, t)
        self.assertEqual(self.kinds(), ["init"])

    def test_unknown_country_refused(self):
        with self.assertRaisesRegex(ApiError, "unknown country"):
            self.reg.propose_update(H.CONTROLLER, H.proposal_text(add=[(H.synthetic_cert("QQ"), "QQ", "synthetic")]))

    def test_recent_roots_bounded(self):
        for i in range(12):
            H.with_anchor(self.reg, H.synthetic_cert("UT", 100 + i))
        self.assertEqual(len(self.reg.csca_roots()), core.RECENT_CSCA_ROOTS)

    def test_stale_proposals_fail_to_apply(self):
        d = H.synthetic_cert("UT", 1)
        p1 = self.reg.propose_update(H.CONTROLLER, H.proposal_text(add=[(d, "UT", "synthetic")]))
        p2 = self.reg.propose_update(H.CONTROLLER, H.proposal_text(add=[(d, "UT", "synthetic")]))
        self.reg.apply_update(H.CONTROLLER, p1)
        with self.assertRaisesRegex(ApiError, "already a trust anchor"):
            self.reg.apply_update(H.CONTROLLER, p2)
        p3 = self.reg.propose_update(H.CONTROLLER, H.proposal_text(remove=[("ab" * 32, "gone")]))
        with self.assertRaisesRegex(ApiError, "not a trust anchor"):
            self.reg.apply_update(H.CONTROLLER, p3)
        self.assertEqual(self.kinds().count("csca_update"), 1)

    def test_shared_key_still_two_leaves(self):
        key = b"\x11" * 64
        H.with_anchor(self.reg, H.synthetic_cert("UT", 1, key=key, kind="ec"))
        H.with_anchor(self.reg, H.synthetic_cert("UT", 2, key=key, kind="ec"))
        self.assertEqual(len(self.reg.trust_anchors(0, 10)), 2)
        self.assertEqual(len(self.reg.csca_leaves()), 2)  # the leaf commits to each certificate's fingerprint

    def test_production_mode(self):
        reg, env = H.new_registry(test_mode=False)
        self.assertEqual(reg.status()["environment"], "production")
        with self.assertRaisesRegex(ApiError, "synthetic"):
            reg.propose_update(H.CONTROLLER, H.proposal_text(add=[(H.synthetic_cert("NL"), "NL", "synthetic")]))
        H.with_anchor(reg)  # a listed https source is fine
        self.assertEqual(reg.trust_anchors(0, 1)[0]["source"], H.SOURCE_URL)

    def test_upgrade_entry(self):
        self.reg.on_upgrade(H.CONTROLLER)
        self.assertEqual(self.kinds(), ["init", "upgrade"])


class ProductionResults(unittest.TestCase):
    def test_environment_production(self):
        reg, env, ver, root = H.ready(test_mode=False)
        rid = H.create(reg)
        info = reg.request_info(rid)
        self.assertEqual(info["environment"], "production")
        pis = H.request_inputs(info, root, H.word_seed("n"))
        r = H.submit(reg, ver, rid, H.request_proof(pis))
        self.assertEqual(r[1]["environment"], "production")


if __name__ == "__main__":
    unittest.main()
