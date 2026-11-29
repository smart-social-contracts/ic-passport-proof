"""The registry's rules (docs/design/protocol.md sections 3-8), over abstract maps and an environment.

`main.py` gives it Basilisk's StableBTreeMaps and the IC; the tests give it dicts and a fake clock. Calls that wait for
another canister are split in two: `begin_*` runs every check that needs no other canister and takes the locks,
`finish_*` (or `abort_*`) runs after the await. A begin that raises has changed nothing.

Values in the maps are plain dicts of ints (< 2^63), bytes, str, bool and None, which is what Basilisk's stable
encoding holds. Field elements are therefore stored as 32-byte big-endian bytes.
"""
from . import countries, crypto_api, dates, proposals, tree
from .protocol import (
    CHIP_AUTH_NAMES,
    CHIP_AUTH_RANK,
    CHIP_AA_FRESH,
    MASK_AGE,
    MASK_ALL,
    MASK_NATIONALITY,
    MASK_NOT_EXPIRED,
    MASK_REQUIRE_AA,
    MAX_PROOF_BYTES,
    REGISTRATION_STEPS,
    REQUEST_INPUTS,
    REQUEST_PREFIX,
    aa_challenge,
    binding,
    binding_halves,
    named_inputs,
    nationality_text,
    principal_text,
    query_hash,
    scope_id,
    sha256,
    u256be,
    u64be,
    valid_circuit_id,
)

ANONYMOUS = b"\x04"
VERSION = "0.1.0"

# Limits. Changing one is a code change, reviewed like any other.
MAX_ATTEMPTS = 5  # verifications per request; then it is closed
# Registrations per request, successful or not (each is up to 3 verifications, about 1B cycles). One document needs
# one; the other two cover a retry after a lost reply or a trust-anchor change while the proofs were verified. A
# request has one answer, so it never needs more than a few documents registered for it.
MAX_REGISTRATIONS_PER_REQUEST = 3
MAX_REQUESTERS = 1000  # the allowlist is read whole by the `requesters` query
MAX_TTL_NS = 24 * 3600 * 10**9  # longest request lifetime
RETENTION_NS = 30 * 24 * 3600 * 10**9  # requests and results are deleted this long after they expire
MAX_SCOPE_BYTES = 256
MAX_AGE = 150
REQ_RATE_WINDOW_NS = 60 * 10**9
REQ_RATE_MAX = 120  # requests per requester per window
# Failed registrations, all callers together (they are anonymous): a token bucket of failed verifications.
# Each registration reserves a token while it is verified; a success gives it back, a failure keeps one token per
# proof that was verified. The bucket holds 30 and refills 5 per minute.
REG_BUCKET = 30
REG_REFILL_NS = 12 * 10**9  # one token per 12 s
_U = 1_000_000  # bucket arithmetic in millionths of a token, so it stays in integers
GC_PER_CALL = 4
STALE_LOCK_NS = 5 * 60 * 10**9
DATE_GRACE_NS = 10 * 60 * 10**9  # current_date may be yesterday's until 00:10 UTC, tomorrow's from 23:50  # a lock older than this was left by a call that trapped after its await
RECENT_CSCA_ROOTS = 9  # the current root and the 8 before it
MAX_PAGE_LEAVES = 8192
MAX_PAGE_LOG = 1000
MAX_PAGE_ANCHORS = 100
MAX_PAGE_ENTRIES = 1000
# Instruction budget per trust-anchor call, and the cost model that enforces it (measured on PocketIC, see
# canisters/README.md). An update may use 40B instructions; a call estimated above the budget is refused.
# Measured 29 Nov 2026: proposing 150 real certificates (326 KB, 951 Poseidon2 permutations) took 12.0B, applying
# them 1.5B; one Poseidon2 permutation is about 8M instructions in CPython on Wasm. The constants are rounded up.
INSTRUCTION_BUDGET = 20 * 10**9
COST_PROPOSE_BASE = 200_000_000
COST_PER_PROPOSAL_BYTE = 15_000
COST_PER_PERMUTATION = 9_000_000
COST_APPLY_BASE = 100_000_000
COST_PER_CSCA_LEAF = 11_000_000  # rebuilding the tree and its entries, per leaf after the change


class ApiError(Exception):
    """A refused call. The message is returned to the caller as `Err`."""


class Maps:
    """The named maps the registry uses. Each needs get, insert, remove, contains_key, range(start, end, limit), len."""

    NAMES = ("config", "requests", "results", "nullifiers", "locks", "leaves", "leaf_index", "anchors",
             "proposals", "log", "expiry", "rates", "metrics", "entries", "requesters")

    def __init__(self, **maps):
        for n in self.NAMES:
            setattr(self, n, maps[n])


class Registry:
    def __init__(self, maps, env):
        """`env` has now() -> ns, self_id() -> principal bytes, is_controller(principal bytes) -> bool."""
        self.m = maps
        self.env = env

    # ---- configuration and authorisation ----------------------------------------------------------------------

    def cfg(self, key, default=None):
        v = self.m.config.get(key)
        return default if v is None else v

    def set_cfg(self, key, value):
        self.m.config.insert(key, value)

    def init(self, caller, verifier_text, test_mode, requesters=()):
        """`requesters` are the principals allowed to create requests. None means a closed registry: nobody may ask."""
        self.set_cfg("verifier", verifier_text)
        self.set_cfg("test_mode", bool(test_mode))
        self.log(caller, "init", "registry %s installed; verifier %s; test_mode %s; %d requesters"
                 % (VERSION, verifier_text, bool(test_mode), len(requesters)))
        for p in requesters:
            self._add_requester(caller, p)

    def on_upgrade(self, caller):
        self.log(caller, "upgrade", "registry upgraded to %s; %d documents, %d trust anchors, %d requesters kept"
                 % (VERSION, tree.size_of(self.tree_state()), self.m.anchors.len(), self.m.requesters.len()))

    @property
    def test_mode(self):
        return bool(self.cfg("test_mode", False))

    @property
    def environment(self):
        return "test" if self.test_mode else "production"

    def is_authorised(self, caller, action):
        """The single authorisation rule for changes (R16). Today: a controller of this canister. A governance
        canister takes over by becoming the controller, or by changing this function."""
        return self.env.is_controller(caller)

    def log(self, caller, kind, summary, proposal_sha256=b""):
        seq = self.cfg("log.next", 0)
        entry = {"seq": seq, "at": self.env.now(), "by": caller, "kind": kind, "summary": summary,
                 "proposal_sha256": proposal_sha256}
        self.m.log.insert(seq, entry)
        self.set_cfg("log.next", seq + 1)
        return entry

    def change_log(self, start, limit):
        return [v for _, v in self.m.log.range(start, None, min(limit, MAX_PAGE_LOG))]

    def record_metric(self, method, instructions):
        m = self.m.metrics.get(method) or {"calls": 0, "last": 0, "max": 0}
        m["calls"] += 1
        m["last"] = instructions
        m["max"] = max(m["max"], instructions)
        self.m.metrics.insert(method, m)

    def metrics(self):
        return [(k, v) for k, v in self.m.metrics.range("", None, 100)]

    # ---- who may ask ------------------------------------------------------------------------------------------------

    def requesters(self):
        return [k for k, _ in self.m.requesters.range(b"", None, MAX_REQUESTERS)]

    def check_requester(self, caller):
        """Raises ApiError unless `caller` may create requests. Only reads, so inspect_message can use it too."""
        if caller == ANONYMOUS:
            raise ApiError("the anonymous principal cannot create requests")
        if not self.m.requesters.contains_key(caller):
            raise ApiError("%s is not an allowed requester of this registry; the controllers add requesters, and the "
                           "`requesters` query lists them" % principal_text(caller))

    def add_requester(self, caller, principal):
        if not self.is_authorised(caller, "add_requester"):
            raise ApiError("not authorised: only controllers may change the allowed requesters")
        return self._add_requester(caller, principal)

    def _add_requester(self, caller, principal):
        if principal in (b"", ANONYMOUS):
            raise ApiError("the anonymous principal cannot be a requester")
        if self.m.requesters.contains_key(principal):
            raise ApiError("%s is already an allowed requester" % principal_text(principal))
        if self.m.requesters.len() >= MAX_REQUESTERS:
            raise ApiError("at most %d requesters" % MAX_REQUESTERS)
        self.m.requesters.insert(principal, True)
        return self.log(caller, "requester_add", "requester %s added" % principal_text(principal))

    def remove_requester(self, caller, principal):
        """Open requests of a removed requester stay stored but can no longer be registered for or answered."""
        if not self.is_authorised(caller, "remove_requester"):
            raise ApiError("not authorised: only controllers may change the allowed requesters")
        if self.m.requesters.remove(principal) is None:
            raise ApiError("%s is not an allowed requester" % principal_text(principal))
        return self.log(caller, "requester_remove", "requester %s removed" % principal_text(principal))

    def status(self):
        return {
            "version": VERSION,
            "environment": self.environment,
            "test_mode": self.test_mode,
            "verifier": self.cfg("verifier", ""),
            "crypto_impl": crypto_api.IMPL,
            "documents": tree.size_of(self.tree_state()),
            "trust_anchors": self.m.anchors.len(),
            "max_attempts": MAX_ATTEMPTS,
        }

    # ---- requests ---------------------------------------------------------------------------------------------

    def begin_create_request(self, caller, spec):
        """Checks before drawing the nonce. Counts the request against the requester's rate."""
        self.check_requester(caller)
        scope, mask, min_age, expires = spec["scope"], spec["mask"], spec["min_age"], spec["expires_at_ns"]
        sb = scope.encode("utf-8")
        if not 0 < len(sb) <= MAX_SCOPE_BYTES:
            raise ApiError("scope must be 1 to %d bytes" % MAX_SCOPE_BYTES)
        if mask & ~MASK_ALL:
            raise ApiError("unknown mask bits; v1 knows 1 nationality, 2 age, 4 not expired, 8 require aa_fresh")
        if mask & MASK_AGE:
            if not 1 <= min_age <= MAX_AGE:
                raise ApiError("min_age must be 1 to %d when age is asked" % MAX_AGE)
        elif min_age != 0:
            raise ApiError("min_age must be 0 when age is not asked")
        now = self.env.now()
        if not now < expires <= now + MAX_TTL_NS:
            raise ApiError("expires_at_ns must be in the future and at most 24 hours ahead")
        w = self.m.rates.get(caller)
        if w is None or now >= w[0] + REQ_RATE_WINDOW_NS:
            w = [now, 0]
        if w[1] >= REQ_RATE_MAX:
            raise ApiError("rate limit: at most %d requests per minute per requester" % REQ_RATE_MAX)
        w[1] += 1
        self.m.rates.insert(caller, w)

    def finish_create_request(self, caller, spec, rand):
        """After raw_rand: store the request with its nonce, binding and identifiers. Returns the request id."""
        if len(rand) != 32:
            raise ApiError("raw_rand returned %d bytes" % len(rand))
        now = self.env.now()
        if spec["expires_at_ns"] <= now:
            raise ApiError("the request expired while it was being created")
        nonce = sha256(b"ipp/v1/nonce" + rand)
        seed = sha256(b"ipp/v1/request-id" + rand)
        rid = int.from_bytes(seed[:8], "big") & ((1 << 63) - 1)
        while rid == 0 or self.m.requests.contains_key(rid):
            seed = sha256(seed)
            rid = int.from_bytes(seed[:8], "big") & ((1 << 63) - 1)
        reg = self.env.self_id()
        sid = scope_id(reg, caller, spec["scope"])
        qh = query_hash(spec["mask"], spec["min_age"])
        b = binding(reg, rid, nonce, sid, caller, spec["expires_at_ns"], qh)
        self.m.requests.insert(rid, {
            "id": rid, "requester": caller, "scope": spec["scope"], "mask": spec["mask"], "min_age": spec["min_age"],
            "expires_at": spec["expires_at_ns"], "created_at": now, "nonce": nonce, "scope_id": u256be(sid),
            "query_hash": qh, "binding": b, "status": "open", "attempts": 0, "last_error": None,
        })
        self.m.expiry.insert(u64be(spec["expires_at_ns"]) + u64be(rid), rid)
        self.gc(now)
        return rid

    def gc(self, now):
        """Delete up to GC_PER_CALL requests (and results) that expired more than RETENTION_NS ago. Nullifiers stay."""
        for k, rid in self.m.expiry.range(b"", None, GC_PER_CALL):
            if int.from_bytes(k[:8], "big") + RETENTION_NS >= now:
                break
            self.m.requests.remove(rid)
            self.m.results.remove(rid)
            self.m.expiry.remove(k)

    def status_of(self, req, now):
        s = req["status"]
        if s == "verified":
            res = self.m.results.get(req["id"])
            return "Superseded" if res and res.get("superseded_by") is not None else "Verified"
        if s == "open" and now > req["expires_at"]:
            return "Expired"
        return {"open": "Open", "verifying": "Verifying", "failed": "Failed"}[s]

    def request_info(self, rid):
        if not 0 < rid < 1 << 63:
            return None
        req = self.m.requests.get(rid)
        if req is None:
            return None
        return {
            "request_id": rid, "registry": self.env.self_id(), "requester": req["requester"], "scope": req["scope"],
            "scope_id": req["scope_id"], "mask": req["mask"], "min_age": req["min_age"],
            "expires_at_ns": req["expires_at"], "created_at_ns": req["created_at"], "nonce": req["nonce"],
            "query_hash": req["query_hash"], "binding": req["binding"], "aa_challenge": aa_challenge(req["binding"]),
            "status": self.status_of(req, self.env.now()), "attempts": req["attempts"],
            "max_attempts": MAX_ATTEMPTS, "environment": self.environment,
        }

    def verified_view(self, res):
        return {
            "request_id": res["request_id"], "nullifier": res["nullifier"], "nationality": res["nationality"],
            "age_over": res["age_over"], "expiry_checked": res["expiry_checked"], "chip_auth": res["chip_auth"],
            "verified_at_ns": res["verified_at"], "environment": res["environment"],
        }

    def result(self, caller, rid):
        """The answer to a request, for its requester only (it holds the disclosed facts)."""
        if not 0 < rid < 1 << 63:
            return None
        req = self.m.requests.get(rid)
        if req is None or req["requester"] != caller:
            return None
        res = self.m.results.get(rid)
        return {
            "request_id": rid, "status": self.status_of(req, self.env.now()),
            "verified": self.verified_view(res) if res else None,
            "superseded_by": res.get("superseded_by") if res else None,
            "environment": self.environment,
        }

    # ---- submit_proof -----------------------------------------------------------------------------------------

    @staticmethod
    def date_accepted(current_date, now):
        """`current_date` (YYYYMMDD) is the UTC date of `now`, or the neighbouring date within DATE_GRACE_NS of
        midnight. Age and expiry are judged on that date, so a wider window would pass "age >= N" a day early."""
        day = dates.day_of_yyyymmdd(current_date)
        if day is None:
            return False
        today, into = divmod(now, dates.NS_PER_DAY)
        return day == today or (day == today - 1 and into < DATE_GRACE_NS) or (
            day == today + 1 and into >= dates.NS_PER_DAY - DATE_GRACE_NS)

    def begin_submit(self, rid, proof):
        """Every check of section 5 that needs no verifier; then mark the request Verifying and lock the nullifier.
        Returns the ticket for finish_submit / abort_submit."""
        if not 0 < rid < 1 << 63:
            raise ApiError("unknown request")
        req = self.m.requests.get(rid)
        if req is None:
            raise ApiError("unknown request")
        now = self.env.now()
        if req["status"] == "verifying":
            if now - req.get("verifying_since", 0) <= STALE_LOCK_NS:
                raise ApiError("another proof for this request is being verified")
            # The last verification never finished (the registry trapped after the verifier answered): forget it.
            # Its attempt stays counted, and its late answer, if one comes, is refused (finish_submit).
            if req.get("verifying_nkey") is not None:
                self._unlock(b"N" + req["verifying_nkey"], rid, req.get("verify_token"))
            req["status"] = "failed" if req["attempts"] >= MAX_ATTEMPTS else "open"
            req["last_error"] = "abandoned after %d s" % (STALE_LOCK_NS // 10**9)
        if req["status"] == "verified":
            raise ApiError("this request has already been answered")
        if req["status"] == "failed":
            raise ApiError("this request failed: %d proofs were rejected" % MAX_ATTEMPTS)
        if now > req["expires_at"]:
            raise ApiError("this request has expired")
        self._require_allowed_requester(req)
        cid, pf, pis = proof["circuit_id"], proof["proof"], proof["public_inputs"]
        if not valid_circuit_id(cid) or not cid.startswith(REQUEST_PREFIX):
            raise ApiError("circuit_id must be a request circuit (request_...)")
        if not 0 < len(pf) <= MAX_PROOF_BYTES:
            raise ApiError("proof size out of range")
        try:
            x = named_inputs(cid, pis)
        except ValueError as e:
            raise ApiError("public inputs: %s" % e)
        if u256be(x["tree_root"]) not in self.tree_state()["roots"]:
            raise ApiError("tree_root is not one of the last %d document tree roots" % tree.RECENT_ROOTS)
        if u256be(x["scope_id"]) != req["scope_id"]:
            raise ApiError("scope_id does not match the request")
        if (x["binding_hi"], x["binding_lo"]) != binding_halves(req["binding"]):
            raise ApiError("binding does not match the request")
        if not self.date_accepted(x["current_date"], now):
            raise ApiError("current_date must be the registry's UTC date (the day before until 00:10, the day after "
                           "from 23:50)")
        if x["mask"] != req["mask"]:
            raise ApiError("mask does not match the request")
        if x["min_age"] != req["min_age"]:
            raise ApiError("min_age does not match the request")
        chip = x["chip_auth"]
        if chip not in CHIP_AUTH_NAMES:
            raise ApiError("chip_auth must be 0, 1 or 2")
        if req["mask"] & MASK_REQUIRE_AA and chip != CHIP_AA_FRESH:
            raise ApiError("the request requires Active Authentication (aa_fresh)")
        if req["mask"] & MASK_NATIONALITY:
            nat = nationality_text(x["nationality"])
            if nat is None:
                raise ApiError("nationality is not a 3-letter code")
        elif x["nationality"] != 0:
            raise ApiError("nationality must be 0 when it is not asked")
        nkey = req["scope_id"] + u256be(x["nullifier"])
        prior = self.m.nullifiers.get(nkey)
        if prior is not None and CHIP_AUTH_RANK[chip] <= CHIP_AUTH_RANK[prior["chip_auth"]]:
            raise ApiError("this document has already answered a request in this scope (nullifier used)")
        lock = self.m.locks.get(b"N" + nkey)
        if lock is not None and now - lock["since"] <= STALE_LOCK_NS:
            raise ApiError("a proof with this nullifier is being verified")
        # all cheap checks passed: lock, and count the attempt before spending the verifier's cycles
        req["status"] = "verifying"
        req["attempts"] += 1
        req["verifying_since"] = now
        req["verifying_nkey"] = nkey
        req["verify_token"] = req["attempts"]
        self.m.requests.insert(rid, req)
        self.m.locks.insert(b"N" + nkey, {"request_id": rid, "since": now, "token": req["attempts"]})
        return {"rid": rid, "circuit_id": cid, "proof": pf, "public_inputs": pis, "nkey": nkey,
                "nullifier": u256be(x["nullifier"]), "chip_auth": chip, "nationality": x["nationality"],
                "token": req["attempts"]}

    def _unlock(self, key, rid, token):
        """Remove a lock only if it is still this attempt's (a stale one may have been taken over)."""
        lock = self.m.locks.get(key)
        if lock is not None and lock.get("request_id", rid) == rid and lock.get("token") == token:
            self.m.locks.remove(key)

    def _current(self, t):
        """The request, if `t` is still its verification in progress; None if that attempt was abandoned."""
        req = self.m.requests.get(t["rid"])
        if req is None or req["status"] != "verifying" or req.get("verify_token") != t["token"]:
            return None
        return req

    def _release_submit(self, t, error):
        req = self._current(t)
        if req is None:
            return None
        self._unlock(b"N" + t["nkey"], t["rid"], t["token"])
        req["status"] = "failed" if req["attempts"] >= MAX_ATTEMPTS else "open"
        req["last_error"] = error[:200]
        self.m.requests.insert(t["rid"], req)
        return req

    def abort_submit(self, t, error):
        """The verifier call failed or something after it raised: restore the request (attempt still counted)."""
        req = self._release_submit(t, error)
        return req is not None and req["status"] == "failed"

    def finish_submit(self, t, ok, error):
        if self._current(t) is None:
            raise ApiError("this verification took longer than %d s and was abandoned; submit the proof again"
                           % (STALE_LOCK_NS // 10**9))
        if not ok:
            closed = self.abort_submit(t, error or "rejected")
            raise ApiError("proof rejected by the verifier: %s%s" % (
                error, "; the request has failed (no more attempts)" if closed else ""))
        now = self.env.now()
        prior = self.m.nullifiers.get(t["nkey"])
        if prior is not None and CHIP_AUTH_RANK[t["chip_auth"]] <= CHIP_AUTH_RANK[prior["chip_auth"]]:
            self.abort_submit(t, "nullifier used")  # cannot happen while the lock is held; kept as a guard
            raise ApiError("this document has already answered a request in this scope (nullifier used)")
        self._unlock(b"N" + t["nkey"], t["rid"], t["token"])
        rid = t["rid"]
        req = self.m.requests.get(rid)
        if prior is not None:
            old = self.m.results.get(prior["request_id"])
            if old is not None:
                old["superseded_by"] = rid
                self.m.results.insert(prior["request_id"], old)
        self.m.nullifiers.insert(t["nkey"], {"request_id": rid, "chip_auth": t["chip_auth"], "at": now})
        mask = req["mask"]
        res = {
            "request_id": rid, "nullifier": t["nullifier"],
            "nationality": nationality_text(t["nationality"]) if mask & MASK_NATIONALITY else None,
            "age_over": req["min_age"] if mask & MASK_AGE else None,
            "expiry_checked": bool(mask & MASK_NOT_EXPIRED),
            "chip_auth": t["chip_auth"], "verified_at": now, "superseded_by": None,
            "supersedes": prior["request_id"] if prior is not None else None,
            "environment": self.environment,
        }
        self.m.results.insert(rid, res)
        req["status"] = "verified"
        req["last_error"] = None
        self.m.requests.insert(rid, req)
        return self.verified_view(res)

    # ---- document tree and register_document -----------------------------------------------------------------

    def tree_state(self):
        return self.cfg("doc.tree") or tree.empty_state()

    def document_tree(self):
        s = self.tree_state()
        return {"size": tree.size_of(s), "root": u256be(tree.root_of(s)), "recent_roots": list(s["roots"])}

    def leaves(self, start, limit):
        return [v for _, v in self.m.leaves.range(start, None, min(limit, MAX_PAGE_LEAVES))]

    def _bucket(self, now):
        """[tokens in millionths, time it was last refilled], refilled up to `now`."""
        b = self.cfg("reg.bucket") or [REG_BUCKET * _U, now]
        units = (now - b[1]) * _U // REG_REFILL_NS
        if units > 0:
            b = [min(REG_BUCKET * _U, b[0] + units), b[1] + units * REG_REFILL_NS // _U]
        if b[0] == REG_BUCKET * _U:
            b[1] = now
        return b

    def _charge(self, tokens):
        """Take (or, if negative, give back) tokens; the bucket goes at most one full bucket into debt."""
        b = self._bucket(self.env.now())
        b[0] = max(-REG_BUCKET * _U, min(REG_BUCKET * _U, b[0] - tokens * _U))
        self.set_cfg("reg.bucket", b)

    def registration_tokens(self):
        return self._bucket(self.env.now())[0] / _U

    def _require_allowed_requester(self, req):
        # Removing a requester stops everything that spends cycles on its requests, including those already open.
        if not self.m.requesters.contains_key(req["requester"]):
            raise ApiError("the requester of this request is no longer allowed")

    def check_registration_request(self, rid):
        """The request a registration is for. It must be open, belong to a requester that is still allowed, and have
        registrations left. Returns it. Only reads, so inspect_message can use it too."""
        req = self.m.requests.get(rid) if 0 < rid < 1 << 63 else None
        if req is None:
            raise ApiError("unknown request")
        status = self.status_of(req, self.env.now())
        if status != "Open":
            raise ApiError("this request is %s; a document can be registered only for an open request" % status)
        self._require_allowed_requester(req)
        if req.get("registrations", 0) >= MAX_REGISTRATIONS_PER_REQUEST:
            raise ApiError("this request has already been used for %d registrations, the most it allows"
                           % MAX_REGISTRATIONS_PER_REQUEST)
        return req

    def begin_register(self, rid, proofs):
        """Every check of section 6 that needs no verifier, the global failure budget, then lock the leaf and count
        the registration against the request."""
        req = self.check_registration_request(rid)
        if len(proofs) != len(REGISTRATION_STEPS):
            raise ApiError("register_document takes %d proofs: reg_dsc_*, reg_sod_*, reg_dg_*" % len(REGISTRATION_STEPS))
        steps, x = [], []
        for (prefix, names), p in zip(REGISTRATION_STEPS, proofs):
            cid = p["circuit_id"]
            if not valid_circuit_id(cid) or not cid.startswith(prefix):
                raise ApiError("expected a %s* circuit, got %r" % (prefix, cid[:64]))
            if not 0 < len(p["proof"]) <= MAX_PROOF_BYTES:
                raise ApiError("proof size out of range")
            try:
                x.append(named_inputs(cid, p["public_inputs"]))
            except ValueError as e:
                raise ApiError("%s public inputs: %s" % (cid, e))
            steps.append((cid, p["proof"], p["public_inputs"]))
        dsc, sod, dg = x
        if u256be(dsc["csca_root"]) not in self.csca_roots():
            raise ApiError("csca_root is not a current or recent trust-anchor root")
        if sod["comm_1"] != dsc["comm_1"]:
            raise ApiError("comm_1 of the DSC and SOD proofs differ")
        if dg["comm_2"] != sod["comm_2"]:
            raise ApiError("comm_2 of the SOD and DG proofs differ")
        leaf = dg["leaf"]
        lb = u256be(leaf)
        if leaf == crypto_api.EMPTY_LEAF:
            raise ApiError("the leaf is the empty value")
        if self.m.leaf_index.contains_key(lb):
            raise ApiError("this leaf is already in the document tree")
        lock = self.m.locks.get(b"L" + lb)
        if lock is not None and self.env.now() - lock["since"] <= STALE_LOCK_NS:
            raise ApiError("this leaf is being registered")
        if tree.size_of(self.tree_state()) >= tree.capacity():
            raise ApiError("the document tree is full")
        now = self.env.now()
        b = self._bucket(now)
        if b[0] < _U:
            wait = ((_U - b[0]) * REG_REFILL_NS // _U + 10**9 - 1) // 10**9
            raise ApiError("registration is rate-limited after too many rejected proofs; retry in %d s" % wait)
        self._charge(1)  # reserved while the proofs are verified
        self.m.locks.insert(b"L" + lb, {"since": now, "token": now})
        req["registrations"] = req.get("registrations", 0) + 1
        self.m.requests.insert(rid, req)
        return {"steps": steps, "leaf": leaf, "csca_root": u256be(dsc["csca_root"]), "token": now}

    def abort_register(self, t):
        key = b"L" + u256be(t["leaf"])
        lock = self.m.locks.get(key)
        if lock is not None and lock.get("token") == t["token"]:
            self.m.locks.remove(key)

    def finish_register(self, t, failure):
        """`failure` is None or (step index, message). On success append the leaf and return LeafInfo."""
        self.abort_register(t)
        if failure is not None:
            i, msg = failure
            if i:
                self._charge(i)  # one token per proof verified
            raise ApiError("proof %d (%s) rejected by the verifier: %s" % (i + 1, t["steps"][i][0], msg))
        self._charge(-1)
        if t["csca_root"] not in self.csca_roots():
            raise ApiError("the trust anchors changed during verification; csca_root is no longer accepted")
        lb = u256be(t["leaf"])
        if self.m.leaf_index.contains_key(lb):
            raise ApiError("this leaf is already in the document tree")
        s = self.tree_state()
        index, root = tree.append(s, t["leaf"])
        self.set_cfg("doc.tree", s)
        self.m.leaves.insert(index, lb)
        self.m.leaf_index.insert(lb, index)
        return {"index": index, "root": u256be(root)}

    # ---- trust anchors (R16) ----------------------------------------------------------------------------------

    def csca_roots(self):
        return self.cfg("csca.roots") or []

    def csca_root(self):
        r = self.csca_roots()
        return r[-1] if r else u256be(crypto_api.csca_tree_root([]))

    def csca_leaves(self):
        return list(self.cfg("csca.leaves") or [])

    def csca_entries(self, start, limit):
        """What the phone needs to rebuild the CSCA tree and its own path: every leaf with its preimage fields."""
        out = []
        for k, v in self.m.entries.range(start, None, min(limit, MAX_PAGE_ENTRIES)):
            out.append({"index": k, "leaf": v["leaf"], "country": v["country"], "not_after": v["not_after"],
                        "fingerprint": v["fingerprint"], "public_key": v["public_key"]})
        return out

    def trust_anchors(self, start, limit):
        limit = min(limit, MAX_PAGE_ANCHORS)
        rows = self.m.anchors.range(b"", None, start + limit)[start:]
        return [{"cert_sha256": k, "country": v["country"], "issuing_states": [x["country"] for x in v["leaves"]],
                 "source": v["source"], "not_after": v["not_after"], "added_at_ns": v["added_at"],
                 "proposal_id": v["proposal_id"], "der": v["der"]} for k, v in rows]

    def _budget(self, what, estimate):
        if estimate > INSTRUCTION_BUDGET:
            raise ApiError("%s would take about %.1fB instructions, more than the %.0fB this registry allows per call; "
                           "split it into smaller proposals (tools/csca-update does, at %d certificates)"
                           % (what, estimate / 1e9, INSTRUCTION_BUDGET / 1e9, proposals.MAX_ADD))

    def propose_update(self, caller, text):
        """Validate a proposal and store it pending, with its new leaves computed (so apply only rebuilds the tree)."""
        if not self.is_authorised(caller, "propose_update"):
            raise ApiError("not authorised: only controllers may propose trust-anchor updates")
        self._budget("parsing this proposal", COST_PROPOSE_BASE + COST_PER_PROPOSAL_BYTE * len(text))
        try:
            p = proposals.parse(text, self.test_mode, dates.utc_day(self.env.now()))
        except proposals.ProposalError as e:
            raise ApiError("invalid proposal: %s" % e)
        perms = sum(crypto_api.leaf_permutations(a["public_key"]) * len(a["issuing_states"]) for a in p["add"])
        self._budget("this proposal", COST_PROPOSE_BASE + COST_PER_PROPOSAL_BYTE * len(text) + COST_PER_PERMUTATION * perms)
        adds = []
        for a in p["add"]:
            fp = crypto_api.csca_fingerprint(a["der"])
            na = min(a["not_after_unix"], crypto_api.MAX_UNIX_U32)
            leaves = [{"country": c, "leaf": u256be(crypto_api.csca_leaf(c, a["public_key"], na, fp))}
                      for c in a["issuing_states"]]
            adds.append({"der": a["der"], "sha256": a["sha256"], "country": a["country"], "source": a["source"],
                         "public_key": a["public_key"], "not_after": na, "not_after_day": a["not_after_day"],
                         "fingerprint": u256be(fp), "leaves": leaves})
        pid = self.cfg("proposal.next", 1)
        summary = "proposal %d (%s): add %d, remove %d" % (pid, p["created_at"], len(p["add"]), len(p["remove"]))
        self.m.proposals.insert(pid, {"id": pid, "status": "pending", "text": text, "sha256": p["sha256"],
                                      "by": caller, "at": self.env.now(), "summary": summary, "applied_at": None,
                                      "add": adds, "remove": p["remove"]})
        self.set_cfg("proposal.next", pid + 1)
        self.log(caller, "propose", summary, p["sha256"])
        return pid

    def proposal(self, pid):
        if not 0 <= pid < 1 << 63:
            return None
        p = self.m.proposals.get(pid)
        if p is None:
            return None
        return {"id": p["id"], "status": p["status"], "sha256": p["sha256"], "by": p["by"], "at": p["at"],
                "summary": p["summary"], "applied_at": p["applied_at"]}

    def apply_update(self, caller, pid):
        """Apply a pending proposal: one logged change. All checks run before the first write, and a call that
        traps (the instruction limit) changes nothing."""
        if not self.is_authorised(caller, "apply_update"):
            raise ApiError("not authorised: only controllers may apply trust-anchor updates")
        if not 0 <= pid < 1 << 63:
            raise ApiError("unknown proposal")
        rec = self.m.proposals.get(pid)
        if rec is None:
            raise ApiError("unknown proposal")
        if rec["status"] != "pending":
            raise ApiError("proposal %d is %s" % (pid, rec["status"]))
        now = self.env.now()
        today = dates.utc_day(now)
        for a in rec["add"]:
            if a["not_after_day"] < today:
                raise ApiError("the proposal adds %s, which has expired since it was proposed" % a["sha256"].hex())
            if self.m.anchors.contains_key(a["sha256"]):
                raise ApiError("the proposal adds %s, which is already a trust anchor" % a["sha256"].hex())
        removed_leaves = 0
        for r in rec["remove"]:
            old = self.m.anchors.get(r["sha256"])
            if old is None:
                raise ApiError("the proposal removes %s, which is not a trust anchor" % r["sha256"].hex())
            removed_leaves += len(old["leaves"])
        total = self.cfg("csca.size", 0) - removed_leaves + sum(len(a["leaves"]) for a in rec["add"])
        if total > 1 << crypto_api.CSCA_TREE_DEPTH:
            raise ApiError("the CSCA tree would hold %d leaves, more than 2^%d" % (total, crypto_api.CSCA_TREE_DEPTH))
        self._budget("applying this proposal", COST_APPLY_BASE + COST_PER_CSCA_LEAF * total)

        for r in rec["remove"]:
            self.m.anchors.remove(r["sha256"])
        for a in rec["add"]:
            self.m.anchors.insert(a["sha256"], {
                "der": a["der"], "country": a["country"], "source": a["source"], "public_key": a["public_key"],
                "not_after": a["not_after"], "fingerprint": a["fingerprint"], "leaves": a["leaves"],
                "added_at": now, "proposal_id": pid,
            })
        # The tree's order is the order certificates were added (the `add` order of each proposal, one leaf per
        # issuing-state code); a removal deletes a certificate's leaves and the later ones move up.
        removed = {r["sha256"] for r in rec["remove"]}
        old_n = self.cfg("csca.size", 0)
        kept, start = [], 0
        if removed:  # rewrite from index 0: later leaves move up
            for i in range(old_n):
                e = self.m.entries.get(i)
                if e["cert_sha256"] not in removed:
                    kept.append(e)
        else:  # only append
            start = old_n
        new = []
        for a in rec["add"]:
            for x in a["leaves"]:
                new.append({"leaf": x["leaf"], "country": x["country"], "not_after": a["not_after"],
                            "fingerprint": a["fingerprint"], "public_key": a["public_key"], "cert_sha256": a["sha256"]})
        leaves = ([e["leaf"] for e in kept] if removed else self.csca_leaves()) + [e["leaf"] for e in new]
        root = u256be(crypto_api.csca_tree_root([int.from_bytes(x, "big") for x in leaves]))
        for i, e in enumerate(kept + new):
            self.m.entries.insert(start + i, e)
        for i in range(len(leaves), old_n):
            self.m.entries.remove(i)
        self.set_cfg("csca.size", len(leaves))
        self.set_cfg("csca.leaves", leaves)
        # A removal may be a revocation, so older roots (which contain the removed key) stop being accepted.
        roots = [root] if rec["remove"] else (self.csca_roots() + [root])[-RECENT_CSCA_ROOTS:]
        self.set_cfg("csca.roots", roots)
        rec["status"] = "applied"
        rec["applied_at"] = now
        self.m.proposals.insert(pid, rec)
        summary = "proposal %d applied: added %d, removed %d; %d trust anchors, %d leaves; csca_root %s" % (
            pid, len(rec["add"]), len(rec["remove"]), self.m.anchors.len(), len(leaves), root.hex()[:16])
        return self.log(caller, "csca_update", summary, rec["sha256"])
