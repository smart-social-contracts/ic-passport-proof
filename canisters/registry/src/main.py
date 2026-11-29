"""ic-passport-proof registry canister (Basilisk 0.17.0).

The Candid interface and the glue to the IC. The rules are in ipp_registry/core.py (host-tested); this file maps
Candid values to it, keeps the state in stable memory, and does the two kinds of await: raw_rand for a request's
nonce and the verifier's `verify`. See canisters/README.md for the API in plain words.
"""
from basilisk import (
    Async,
    Opt,
    Principal,
    Record,
    StableBTreeMap,
    Variant,
    Vec,
    blob,
    ic,
    init,
    inspect_message,
    nat8,
    nat32,
    nat64,
    null,
    post_upgrade,
    query,
    text,
    update,
    void,
)

from ipp_registry import candid_raw
from ipp_registry.core import ApiError, Maps, Registry


# ---- Candid types ------------------------------------------------------------------------------------------------

class InitArgs(Record):
    verifier: Principal
    test_mode: bool
    requesters: Vec[Principal]


class RequestSpec(Record):
    scope: text
    mask: nat8
    min_age: nat8
    expires_at_ns: nat64


class RequestStatus(Variant, total=False):
    Open: null
    Verifying: null
    Verified: null
    Superseded: null
    Expired: null
    Failed: null


class RequestInfo(Record):
    request_id: nat64
    registry: Principal
    requester: Principal
    scope: text
    scope_id: blob
    mask: nat8
    min_age: nat8
    expires_at_ns: nat64
    created_at_ns: nat64
    nonce: blob
    query_hash: blob
    binding: blob
    aa_challenge: blob
    status: RequestStatus
    attempts: nat32
    max_attempts: nat32
    environment: text


class ChipAuth(Variant, total=False):
    none_unsupported: null
    aa_fresh: null
    aa_skipped: null


class Proof(Record):
    circuit_id: text
    proof: blob
    public_inputs: blob


class Verified(Record):
    request_id: nat64
    nullifier: blob
    nationality: Opt[text]
    age_over: Opt[nat8]
    expiry_checked: bool
    chip_auth: ChipAuth
    verified_at_ns: nat64
    environment: text


class RequestResult(Record):
    request_id: nat64
    status: RequestStatus
    verified: Opt[Verified]
    superseded_by: Opt[nat64]
    environment: text


class LeafInfo(Record):
    index: nat64
    root: blob


class TreeInfo(Record):
    size: nat64
    root: blob
    recent_roots: Vec[blob]


class LogEntry(Record):
    seq: nat64
    at: nat64
    by: Principal
    kind: text
    summary: text
    proposal_sha256: blob


class TrustAnchor(Record):
    cert_sha256: blob
    country: text
    issuing_states: Vec[text]
    source: text
    not_after: nat64
    added_at_ns: nat64
    proposal_id: nat64
    der: blob


class CscaEntry(Record):
    index: nat64
    leaf: blob
    country: text
    not_after: nat64
    fingerprint: blob
    public_key: blob


class ProposalInfo(Record):
    id: nat64
    status: text
    sha256: blob
    by: Principal
    at: nat64
    summary: text
    applied_at: Opt[nat64]


class Status(Record):
    version: text
    environment: text
    test_mode: bool
    verifier: Principal
    crypto_impl: text
    documents: nat64
    trust_anchors: nat64
    max_attempts: nat32


class Metric(Record):
    method: text
    calls: nat64
    last_instructions: nat64
    max_instructions: nat64


class CreateRequestResult(Variant, total=False):
    Ok: nat64
    Err: text


class SubmitResult(Variant, total=False):
    Ok: Verified
    Err: text


class RegisterResult(Variant, total=False):
    Ok: LeafInfo
    Err: text


class ProposeResult(Variant, total=False):
    Ok: nat64
    Err: text


class ApplyResult(Variant, total=False):
    Ok: LogEntry
    Err: text


class RequesterResult(Variant, total=False):
    Ok: LogEntry
    Err: text


# ---- state -------------------------------------------------------------------------------------------------------
# Memory ids 0-14. Basilisk reserves 254 for its file store.

MAPS = Maps(
    config=StableBTreeMap[text, text](memory_id=0, max_key_size=64, max_value_size=4096),
    requests=StableBTreeMap[nat64, text](memory_id=1, max_key_size=16, max_value_size=2048),
    results=StableBTreeMap[nat64, text](memory_id=2, max_key_size=16, max_value_size=1024),
    nullifiers=StableBTreeMap[blob, text](memory_id=3, max_key_size=80, max_value_size=256),
    locks=StableBTreeMap[blob, text](memory_id=4, max_key_size=80, max_value_size=256),
    leaves=StableBTreeMap[nat64, blob](memory_id=5, max_key_size=16, max_value_size=48),
    leaf_index=StableBTreeMap[blob, nat64](memory_id=6, max_key_size=48, max_value_size=16),
    anchors=StableBTreeMap[blob, text](memory_id=7, max_key_size=48, max_value_size=20000),
    proposals=StableBTreeMap[nat64, text](memory_id=8, max_key_size=16, max_value_size=2000000),
    log=StableBTreeMap[nat64, text](memory_id=9, max_key_size=16, max_value_size=2048),
    expiry=StableBTreeMap[blob, nat64](memory_id=10, max_key_size=32, max_value_size=16),
    rates=StableBTreeMap[blob, text](memory_id=11, max_key_size=48, max_value_size=64),
    metrics=StableBTreeMap[text, text](memory_id=12, max_key_size=64, max_value_size=128),
    entries=StableBTreeMap[nat64, text](memory_id=13, max_key_size=16, max_value_size=1024),
    requesters=StableBTreeMap[blob, bool](memory_id=14, max_key_size=32, max_value_size=16),
)


class _Env:
    def now(self):
        return ic.time()

    def self_id(self):
        return ic.id().bytes

    def is_controller(self, caller):
        return ic.is_controller(Principal(caller).to_str())


REG = Registry(MAPS, _Env())
MANAGEMENT = "aaaaa-aa"


def _caller():
    return ic.caller().bytes


def _principal(b):
    return Principal(b)


def _variant(name):
    return {name: None}


def _verified(v):
    return {
        "request_id": v["request_id"], "nullifier": v["nullifier"], "nationality": v["nationality"],
        "age_over": v["age_over"], "expiry_checked": v["expiry_checked"],
        "chip_auth": _variant({0: "none_unsupported", 1: "aa_fresh", 2: "aa_skipped"}[v["chip_auth"]]),
        "verified_at_ns": v["verified_at_ns"], "environment": v["environment"],
    }


def _log_entry(e):
    return {"seq": e["seq"], "at": e["at"], "by": _principal(e["by"]), "kind": e["kind"], "summary": e["summary"],
            "proposal_sha256": e["proposal_sha256"]}


def _metric(name):
    REG.record_metric(name, ic.performance_counter(1))


# ---- lifecycle ---------------------------------------------------------------------------------------------------

@init
def init_registry(args: InitArgs) -> void:
    REG.init(_caller(), args["verifier"].to_str(), args["test_mode"], [p.bytes for p in args["requesters"]])


@post_upgrade
def upgrade_registry() -> void:
    REG.on_upgrade(_caller())


@inspect_message
def inspect_ingress() -> void:
    """Drops an ingress call that the method would refuse, before it runs, so that it costs no cycles. This is only an
    optimisation: it is not run for calls from other canisters, and the methods check everything again. It never drops
    a call it did not understand."""
    refusal = None
    try:
        method = ic.method_name()
        if method == "create_request":
            REG.check_requester(_caller())
        elif method == "register_document":
            rid = candid_raw.first_nat64_arg(ic.arg_data_raw())
            if rid is not None:
                REG.check_registration_request(rid)
    except ApiError as e:
        refusal = str(e)
    if refusal is not None:
        ic.trap(refusal)
    ic.accept_message()


# ---- requests ----------------------------------------------------------------------------------------------------

@update
def create_request(spec: RequestSpec) -> Async[CreateRequestResult]:
    """Create a request; the caller (not anonymous) becomes its requester. Returns the request id."""
    caller = _caller()
    try:
        REG.begin_create_request(caller, spec)
    except ApiError as e:
        return {"Err": str(e)}
    r = yield ic.call_raw(Principal.from_str(MANAGEMENT), "raw_rand", candid_raw.EMPTY_ARGS, 0)
    try:
        if r.Err is not None:
            return {"Err": "raw_rand failed: %s" % r.Err}
        rid = REG.finish_create_request(caller, spec, candid_raw.decode_blob_reply(r.Ok))
    except ApiError as e:
        return {"Err": str(e)}
    except Exception as e:
        return {"Err": "internal error: %r" % e}
    _metric("create_request")
    return {"Ok": rid}


@query
def request_info(request_id: nat64) -> Opt[RequestInfo]:
    """What the phone needs to build the proof: nonce, binding, scope_id, aa_challenge, query and status."""
    i = REG.request_info(request_id)
    if i is None:
        return None
    i["registry"] = _principal(i["registry"])
    i["requester"] = _principal(i["requester"])
    i["status"] = _variant(i["status"])
    return i


@query
def result(request_id: nat64) -> Opt[RequestResult]:
    """The answer to a request. Only its requester gets it."""
    r = REG.result(_caller(), request_id)
    if r is None:
        return None
    r["status"] = _variant(r["status"])
    r["verified"] = _verified(r["verified"]) if r["verified"] else None
    return r


@update
def submit_proof(request_id: nat64, proof: Proof) -> Async[SubmitResult]:
    """Answer a request with a request-circuit proof. Anyone may call it (the app calls as anonymous)."""
    try:
        t = REG.begin_submit(request_id, proof)
    except ApiError as e:
        return {"Err": str(e)}
    args = candid_raw.encode_verify_args(t["circuit_id"], t["proof"], t["public_inputs"])
    r = yield ic.call_raw(Principal.from_str(REG.cfg("verifier")), "verify", args, 0)
    try:
        if r.Err is not None:
            ok, err = False, "verifier call failed: %s" % r.Err
        else:
            ok, err = candid_raw.decode_unit_result_reply(r.Ok)
        v = REG.finish_submit(t, ok, err)
    except ApiError as e:
        _metric("submit_proof")
        return {"Err": str(e)}
    except Exception as e:
        try:
            REG.abort_submit(t, "internal error")
        except Exception:
            pass
        return {"Err": "internal error: %r" % e}
    _metric("submit_proof")
    return {"Ok": _verified(v)}


# ---- documents ---------------------------------------------------------------------------------------------------

@update
def register_document(request_id: nat64, proofs: Vec[Proof]) -> Async[RegisterResult]:
    """Register a document for an open request of an allowed requester: the CSCA->DSC, DSC->SOD and SOD->DG proofs, in
    this order. Appends the leaf. A request allows 3 registrations."""
    try:
        t = REG.begin_register(request_id, proofs)
    except ApiError as e:
        return {"Err": str(e)}
    failure = None
    try:
        for i, (cid, pf, pis) in enumerate(t["steps"]):
            r = yield ic.call_raw(Principal.from_str(REG.cfg("verifier")), "verify",
                                  candid_raw.encode_verify_args(cid, pf, pis), 0)
            if r.Err is not None:
                failure = (i, "verifier call failed: %s" % r.Err)
            else:
                ok, err = candid_raw.decode_unit_result_reply(r.Ok)
                if not ok:
                    failure = (i, err)
            if failure is not None:
                break
        info = REG.finish_register(t, failure)
    except ApiError as e:
        _metric("register_document")
        return {"Err": str(e)}
    except Exception as e:
        try:
            REG.abort_register(t)
        except Exception:
            pass
        return {"Err": "internal error: %r" % e}
    _metric("register_document")
    return {"Ok": info}


@query
def document_tree() -> TreeInfo:
    return REG.document_tree()


@query
def leaves(start: nat64, limit: nat32) -> Vec[blob]:
    """Leaves start .. start+limit (at most 8192), 32 bytes each, for the phone to compute its own path."""
    return REG.leaves(start, limit)


# ---- trust anchors -----------------------------------------------------------------------------------------------

@query
def csca_root() -> blob:
    return REG.csca_root()


@query
def csca_leaves() -> Vec[blob]:
    """The CSCA tree's leaves in tree order."""
    return REG.csca_leaves()


@query
def csca_entries(start: nat64, limit: nat32) -> Vec[CscaEntry]:
    """CSCA tree leaves start .. start+limit (at most 1000) with the fields they hash: the phone downloads them all
    and computes its own path, so the canister does not learn which country's certificate it uses."""
    return REG.csca_entries(start, limit)


@query
def trust_anchors(start: nat32, limit: nat32) -> Vec[TrustAnchor]:
    """Trust anchors ordered by certificate sha256, with DER and provenance (at most 100 per page)."""
    return REG.trust_anchors(start, limit)


@update
def propose_update(proposal: text) -> ProposeResult:
    """Controllers only. Validates an ipp-csca-proposal/1 file (PROPOSALS.md) and stores it as pending."""
    try:
        pid = REG.propose_update(_caller(), proposal)
    except ApiError as e:
        return {"Err": str(e)}
    _metric("propose_update")
    return {"Ok": pid}


@update
def apply_update(proposal_id: nat64) -> ApplyResult:
    """Controllers only. Applies a pending proposal and appends it to the change log."""
    try:
        e = REG.apply_update(_caller(), proposal_id)
    except ApiError as e:
        return {"Err": str(e)}
    _metric("apply_update")
    return {"Ok": _log_entry(e)}


@query
def proposal(proposal_id: nat64) -> Opt[ProposalInfo]:
    p = REG.proposal(proposal_id)
    if p is None:
        return None
    p["by"] = _principal(p["by"])
    return p


@query
def requesters() -> Vec[Principal]:
    """The principals that may create requests. Empty means nobody may."""
    return [_principal(p) for p in REG.requesters()]


@update
def add_requester(requester: Principal) -> RequesterResult:
    """Controllers only. Allows a principal to create requests; the change is appended to the change log."""
    try:
        e = REG.add_requester(_caller(), requester.bytes)
    except ApiError as e:
        return {"Err": str(e)}
    _metric("add_requester")
    return {"Ok": _log_entry(e)}


@update
def remove_requester(requester: Principal) -> RequesterResult:
    """Controllers only. Stops a principal creating requests, and stops registrations and proofs for its open ones."""
    try:
        e = REG.remove_requester(_caller(), requester.bytes)
    except ApiError as e:
        return {"Err": str(e)}
    _metric("remove_requester")
    return {"Ok": _log_entry(e)}


@query
def change_log(start: nat64, limit: nat32) -> Vec[LogEntry]:
    """Entries seq = start .. start+limit (at most 1000). The log is append-only."""
    return [_log_entry(e) for e in REG.change_log(start, limit)]


@query
def status() -> Status:
    s = REG.status()
    s["verifier"] = Principal.from_str(s["verifier"])
    return s


@query
def metrics() -> Vec[Metric]:
    """Instructions used by the registry's own part of each update method (performance counter 1)."""
    return [{"method": k, "calls": v["calls"], "last_instructions": v["last"], "max_instructions": v["max"]}
            for k, v in REG.metrics()]
