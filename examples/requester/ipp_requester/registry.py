"""The registry's requester calls (canisters/registry/registry.did), typed. Every call is a signed, replicated call whose
certificate is checked, `result` included: it is declared as a query, but a query's answer is not certified, and the
requester acts on it."""
import time

from . import candid
from .candid import NAT8, NAT64, TEXT, Record
from .principal import Principal

# Query mask bits (protocol section 4).
NATIONALITY, AGE, NOT_EXPIRED, REQUIRE_AA = 1, 2, 4, 8
MAX_EXPIRY_NS = 24 * 3600 * 10**9

REQUEST_SPEC = Record((("scope", TEXT), ("mask", NAT8), ("min_age", NAT8), ("expires_at_ns", NAT64)))
TERMINAL = ("Verified", "Superseded", "Expired", "Failed")

# Field and case names to resolve when decoding the registry's answers.
NAMES = (
    "Ok Err request_id status verified superseded_by environment nullifier nationality age_over expiry_checked "
    "chip_auth verified_at_ns aa_fresh aa_skipped none_unsupported Open Verifying Verified Superseded Expired Failed "
    "version test_mode verifier crypto_impl documents trust_anchors max_attempts"
).split()

# What each chip_auth level means, for people (protocol section 4).
CHIP_AUTH = {
    "aa_fresh": "the chip signed this request's challenge (Active Authentication)",
    "aa_skipped": "the document supports Active Authentication, but this proof did not use it",
    "none_unsupported": "the document has no Active Authentication: a copy of its chip data could have made this proof",
}


class RegistryRefused(Exception):
    """The registry answered Err(text)."""


class Registry:
    def __init__(self, agent, canister: Principal):
        self.agent, self.canister = agent, canister

    def _call(self, method: str, args) -> object:
        return candid.decode(self.agent.call(self.canister, method, candid.encode(args)), NAMES)[0]

    def create_request(self, scope: str, mask: int, min_age: int, expires_in_s: int) -> int:
        """Creates a request; the caller becomes its requester. Returns the request id."""
        expires_at_ns = time.time_ns() + int(expires_in_s * 10**9)
        case, value = self._call("create_request", [(REQUEST_SPEC, {"scope": scope, "mask": mask, "min_age": min_age, "expires_at_ns": expires_at_ns})])
        if case != "Ok":
            raise RegistryRefused(value)
        return value

    def result(self, request_id: int):
        """The request's status and, once verified, the facts the proof showed. Only the requester may read it.
        None if the registry has no such request (or it was deleted, 30 days after it expired)."""
        return self._call("result", [(NAT64, request_id)])

    def status(self) -> dict:
        """The registry's version and environment ("test" on a registry installed in test mode)."""
        return self._call("status", [])

    def wait_result(self, request_id: int, timeout_s: float, poll_s: float = 2.0):
        """Polls `result` until the request is answered, expired or failed, or until `timeout_s` passed."""
        deadline = time.monotonic() + timeout_s
        while True:
            answer = self.result(request_id)
            if answer is None or answer["status"][0] in TERMINAL or time.monotonic() >= deadline:
                return answer
            time.sleep(poll_s)


def deep_link(registry: Principal, request_id: int) -> str:
    """What the phone opens (protocol section 9); a QR code carries the same text."""
    return "ipp://request?c=%s&r=%d" % (registry, request_id)

