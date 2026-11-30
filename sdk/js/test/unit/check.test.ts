import assert from "node:assert/strict";
import { test } from "node:test";
import { acceptTakeover, checkResult, isTakeover, MemoryNullifierStore, type CountedIn, type ExpectedRequest, type NullifierStore, type ResultPolicy, type Verdict } from "../../src/check.js";
import { toHex } from "../../src/bytes.js";
import { REGISTRY, verified, verifiedResult } from "../helpers.js";

const REQUEST: ExpectedRequest = { registry: REGISTRY, requestId: 42n, scope: "club", query: { nationality: true, minAge: 18, notExpired: true, requireFreshAa: true } };
const PRODUCTION: ResultPolicy = { environment: "production", chipAuth: "aa_fresh" };

function rejected(verdict: Verdict) {
  assert.equal(verdict.ok, false);
  return verdict as Extract<Verdict, { ok: false }>;
}

test("a result that shows everything asked, in production, is accepted with its facts", async () => {
  const verdict = await checkResult(verifiedResult(), REQUEST, PRODUCTION, new MemoryNullifierStore());
  assert.deepEqual(verdict, {
    ok: true,
    facts: {
      requestId: 42n,
      nullifier: toHex(verified().nullifier),
      nationality: "DEU",
      ageOver: 18,
      chipAuth: "aa_fresh",
      verifiedAtNs: 1_700_000_000_000_000_000n,
    },
  });
});

test("a result of a test registry is refused for production, and only then", async () => {
  const result = verifiedResult({ environment: "test" }, { environment: "test" });
  const refused = rejected(await checkResult(result, REQUEST, PRODUCTION, new MemoryNullifierStore()));
  assert.equal(refused.reason, "wrong_environment");
  const accepted = await checkResult(result, REQUEST, { ...PRODUCTION, environment: "test" }, new MemoryNullifierStore());
  assert.equal(accepted.ok, true);
  assert.equal(rejected(await checkResult(verifiedResult(), REQUEST, { ...PRODUCTION, environment: "test" }, new MemoryNullifierStore())).reason, "wrong_environment");
});

test("either environment field saying test is enough to refuse", async () => {
  const store = new MemoryNullifierStore();
  assert.equal(rejected(await checkResult(verifiedResult({}, { environment: "test" }), REQUEST, PRODUCTION, store)).reason, "wrong_environment");
  assert.equal(rejected(await checkResult(verifiedResult({ environment: "test" }), REQUEST, PRODUCTION, store)).reason, "wrong_environment");
});

test("a weaker chip authentication is refused when fresh is needed", async () => {
  for (const chipAuth of ["aa_skipped", "none_unsupported"] as const) {
    const verdict = rejected(await checkResult(verifiedResult({ chipAuth }), REQUEST, PRODUCTION, new MemoryNullifierStore()));
    assert.equal(verdict.reason, "chip_auth_too_weak", chipAuth);
  }
});

test("a request that asked for fresh Active Authentication needs it whatever the policy says", async () => {
  const lax: ResultPolicy = { environment: "production", chipAuth: "any" };
  assert.equal(rejected(await checkResult(verifiedResult({ chipAuth: "aa_skipped" }), REQUEST, lax, new MemoryNullifierStore())).reason, "chip_auth_too_weak");
});

test("with the policy 'any' a weak chip authentication is accepted for a request that did not ask for more", async () => {
  const request: ExpectedRequest = { ...REQUEST, query: { nationality: true } };
  const lax: ResultPolicy = { environment: "production", chipAuth: "any" };
  const verdict = await checkResult(verifiedResult({ chipAuth: "none_unsupported" }), request, lax, new MemoryNullifierStore());
  assert.equal(verdict.ok, true);
  assert.equal(rejected(await checkResult(verifiedResult({ chipAuth: "none_unsupported" }), request, PRODUCTION, new MemoryNullifierStore())).reason, "chip_auth_too_weak");
});

test("a passport counts once per scope: the same request twice is fine, another request is refused", async () => {
  const store = new MemoryNullifierStore();
  assert.equal((await checkResult(verifiedResult(), REQUEST, PRODUCTION, store)).ok, true);
  assert.equal((await checkResult(verifiedResult(), REQUEST, PRODUCTION, store)).ok, true, "the same request again (a retry)");
  const other: ExpectedRequest = { ...REQUEST, requestId: 43n };
  const refused = rejected(await checkResult(verifiedResult({ requestId: 43n }, { requestId: 43n }), other, PRODUCTION, store));
  assert.equal(refused.reason, "already_counted");
  assert.equal(refused.countedBy, 42n);
});

test("the same passport in another scope, or another passport in the same scope, is a new one", async () => {
  const store = new MemoryNullifierStore();
  assert.equal((await checkResult(verifiedResult(), REQUEST, PRODUCTION, store)).ok, true);
  const otherScope: ExpectedRequest = { ...REQUEST, requestId: 43n, scope: "forum" };
  assert.equal((await checkResult(verifiedResult({ requestId: 43n }, { requestId: 43n }), otherScope, PRODUCTION, store)).ok, true);
  const otherPassport = verifiedResult({ requestId: 44n, nullifier: new Uint8Array(32).fill(9) }, { requestId: 44n });
  assert.equal((await checkResult(otherPassport, { ...REQUEST, requestId: 44n }, PRODUCTION, store)).ok, true);
});

test("a result that fails a check does not use up the passport", async () => {
  const store = new MemoryNullifierStore();
  assert.equal(rejected(await checkResult(verifiedResult({ chipAuth: "aa_skipped" }), REQUEST, PRODUCTION, store)).reason, "chip_auth_too_weak");
  const retry: ExpectedRequest = { ...REQUEST, requestId: 43n };
  assert.equal((await checkResult(verifiedResult({ requestId: 43n }, { requestId: 43n }), retry, PRODUCTION, store)).ok, true);
});

test("a request that is not verified is refused, with its status", async () => {
  for (const status of ["Open", "Verifying", "Expired", "Failed"] as const) {
    const verdict = rejected(await checkResult({ requestId: 42n, status, environment: "production" }, REQUEST, PRODUCTION, new MemoryNullifierStore()));
    assert.equal(verdict.reason, "not_verified", status);
    assert.match(verdict.detail, new RegExp(status));
  }
  assert.equal(rejected(await checkResult(undefined, REQUEST, PRODUCTION, new MemoryNullifierStore())).reason, "not_verified");
});

test("a superseded request says which request took over", async () => {
  const result = verifiedResult({}, { status: "Superseded", supersededBy: 50n });
  const verdict = rejected(await checkResult(result, REQUEST, PRODUCTION, new MemoryNullifierStore()));
  assert.equal(verdict.reason, "superseded");
  assert.equal(verdict.supersededBy, 50n);
});

test("a result for another request is refused", async () => {
  const store = new MemoryNullifierStore();
  assert.equal(rejected(await checkResult(verifiedResult({}, { requestId: 41n }), REQUEST, PRODUCTION, store)).reason, "wrong_request");
  assert.equal(rejected(await checkResult(verifiedResult({ requestId: 41n }), REQUEST, PRODUCTION, store)).reason, "wrong_request");
});

test("a result that leaves out something that was asked is refused", async () => {
  const store = new MemoryNullifierStore();
  const asked = (change: Parameters<typeof verified>[0]) => checkResult(verifiedResult(change), REQUEST, PRODUCTION, store);
  assert.equal(rejected(await asked({ nationality: undefined })).reason, "fact_missing");
  assert.equal(rejected(await asked({ nationality: "DE" })).reason, "fact_missing");
  assert.equal(rejected(await asked({ ageOver: undefined })).reason, "fact_missing");
  assert.equal(rejected(await asked({ ageOver: 17 })).reason, "fact_missing");
  assert.equal(rejected(await asked({ expiryChecked: false })).reason, "fact_missing");
  assert.equal(rejected(await asked({ nullifier: new Uint8Array(31) })).reason, "fact_missing");
});

test("an age above the one asked is fine, and facts that were not asked are not required", async () => {
  const request: ExpectedRequest = { ...REQUEST, query: { minAge: 18, requireFreshAa: true } };
  const result = verifiedResult({ ageOver: 21, nationality: undefined, expiryChecked: false });
  assert.equal((await checkResult(result, request, PRODUCTION, new MemoryNullifierStore())).ok, true);
});

test("the in-memory store keeps registries, scopes and identifiers apart", async () => {
  const store = new MemoryNullifierStore();
  const key = { registry: "r", scope: "s", nullifier: "n" };
  assert.equal(await store.claim(key, 1n), 1n);
  assert.equal(await store.claim(key, 2n), 1n, "another request, same passport");
  assert.equal(await store.claim(key, 1n), 1n, "the same request again");
  assert.equal(await store.claim({ ...key, registry: "other" }, 3n), 3n, "another registry");
  assert.equal(await store.claim({ ...key, scope: "other" }, 4n), 4n, "another scope");
  assert.equal(await store.claim({ ...key, nullifier: "other" }, 5n), 5n, "another passport");
  assert.equal(await store.claim({ registry: "a", scope: 'b","c', nullifier: "d" }, 6n), 6n);
  assert.equal(await store.claim({ registry: 'a","b', scope: "c", nullifier: "d" }, 7n), 7n, "a separator inside a field mixes nothing up");
});

test("a passport counted in one registry is not counted in another: the identifiers differ there, and so does the key", async () => {
  const store = new MemoryNullifierStore();
  assert.equal((await checkResult(verifiedResult(), REQUEST, PRODUCTION, store)).ok, true);
  const elsewhere: ExpectedRequest = { ...REQUEST, registry: "aaaaa-aa", requestId: 43n };
  assert.equal((await checkResult(verifiedResult({ requestId: 43n }, { requestId: 43n }), elsewhere, PRODUCTION, store)).ok, true);
});

test("a policy that is not exactly one of the allowed values is refused, whatever the result", async () => {
  const results = [verifiedResult(), verifiedResult({ chipAuth: "aa_skipped" }), undefined];
  for (const result of results) {
    for (const chipAuth of ["aa-fresh", "fresh", "AA_FRESH", "", undefined, null, true, "aa_fresh "]) {
      const policy = { environment: "production", chipAuth } as unknown as ResultPolicy;
      await assert.rejects(checkResult(result, REQUEST, policy, new MemoryNullifierStore()), TypeError, `chipAuth ${String(chipAuth)}`);
    }
    for (const environment of ["prod", "Production", "", undefined, null, "production "]) {
      const policy = { environment, chipAuth: "aa_fresh" } as unknown as ResultPolicy;
      await assert.rejects(checkResult(result, REQUEST, policy, new MemoryNullifierStore()), TypeError, `environment ${String(environment)}`);
    }
  }
  await assert.rejects(checkResult(verifiedResult(), REQUEST, {} as ResultPolicy, new MemoryNullifierStore()), TypeError);
});

test("a policy that is refused does not count the passport", async () => {
  const store = new MemoryNullifierStore();
  const policy = { environment: "production", chipAuth: "aa-fresh" } as unknown as ResultPolicy;
  await assert.rejects(checkResult(verifiedResult({ chipAuth: "aa_skipped" }), { ...REQUEST, query: {} }, policy, store), TypeError);
  assert.equal(await store.claim({ registry: REGISTRY, scope: "club", nullifier: toHex(verified().nullifier) }, 99n), 99n);
});

test("a Verified result that also says it was superseded is refused", async () => {
  const verdict = rejected(await checkResult(verifiedResult({}, { supersededBy: 50n }), REQUEST, PRODUCTION, new MemoryNullifierStore()));
  assert.equal(verdict.reason, "superseded");
  assert.equal(verdict.supersededBy, 50n);
});

test("a takeover is what the older result says it is: Superseded, by this request", () => {
  const older = verifiedResult({ requestId: 41n }, { requestId: 41n, status: "Superseded", supersededBy: 42n });
  assert.equal(isTakeover(older, 41n, 42n), true);
  assert.equal(isTakeover(older, 41n, 43n), false, "taken over by another request");
  assert.equal(isTakeover(older, 40n, 42n), false, "the result is of another request");
  assert.equal(isTakeover(undefined, 41n, 42n), false, "no result");
  assert.equal(isTakeover(verifiedResult({ requestId: 41n }, { requestId: 41n }), 41n, 42n), false, "not superseded");
  assert.equal(isTakeover(verifiedResult({ requestId: 41n }, { requestId: 41n, status: "Open", supersededBy: 42n }), 41n, 42n), false, "not Superseded");
});

test("the in-memory store moves a record only from the request that holds it, and says whether the new one holds it now", async () => {
  const store = new MemoryNullifierStore();
  const key = { registry: "r", scope: "s", nullifier: "n" };
  assert.equal(await store.reassign(key, 1n, 2n), false, "nothing is counted yet");
  assert.equal(await store.claim(key, 3n), 3n, "the failed move recorded nothing");
  assert.equal(await store.reassign(key, 1n, 2n), false, "another request holds it");
  assert.equal(await store.claim(key, 4n), 3n, "and it still does");
  assert.equal(await store.reassign({ ...key, scope: "other" }, 3n, 2n), false, "a record of another scope is not this one");
  assert.equal(await store.reassign(key, 3n, 2n), true);
  assert.equal(await store.claim(key, 5n), 2n, "the passport counts under the new request now");
  assert.equal(await store.reassign(key, 3n, 2n), true, "a retry of the same move is safe");
});

test("a takeover: the newer request is already_counted until the store is pointed at it, and the older never counts again", async () => {
  const store = new MemoryNullifierStore();
  const older: ExpectedRequest = { ...REQUEST, requestId: 41n, query: { ...REQUEST.query, requireFreshAa: false } };
  assert.equal((await checkResult(verifiedResult({ requestId: 41n, chipAuth: "aa_skipped" }, { requestId: 41n }), older, { ...PRODUCTION, chipAuth: "any" }, store)).ok, true);

  const newer = verifiedResult();
  const refused = rejected(await checkResult(newer, REQUEST, PRODUCTION, store));
  assert.equal(refused.reason, "already_counted");
  assert.equal(refused.countedBy, 41n);

  const taken = verifiedResult({ requestId: 41n }, { requestId: 41n, status: "Superseded", supersededBy: 42n });
  assert.equal(await acceptTakeover(refused, taken, REQUEST, store), true);
  assert.equal((await checkResult(newer, REQUEST, PRODUCTION, store)).ok, true, "the newer request counts now, and again on every poll");
  assert.equal(rejected(await checkResult(taken, older, PRODUCTION, store)).reason, "superseded", "the older one does not");
  assert.equal(await acceptTakeover(refused, taken, REQUEST, store), true, "a second poll that saw the same verdict moves nothing twice");
});

test("a takeover is accepted only when the older request really was taken over by this one", async () => {
  const store = new MemoryNullifierStore();
  assert.equal((await checkResult(verifiedResult({ requestId: 41n }, { requestId: 41n }), { ...REQUEST, requestId: 41n }, PRODUCTION, store)).ok, true);
  const refused = rejected(await checkResult(verifiedResult(), REQUEST, PRODUCTION, store));
  assert.equal(refused.reason, "already_counted");

  const stillVerified = verifiedResult({ requestId: 41n }, { requestId: 41n });
  const takenByAnother = verifiedResult({ requestId: 41n }, { requestId: 41n, status: "Superseded", supersededBy: 43n });
  for (const [what, older] of [["no result", undefined], ["not superseded", stillVerified], ["superseded by another request", takenByAnother]] as const) {
    assert.equal(await acceptTakeover(refused, older, REQUEST, store), false, what);
  }
  assert.equal(rejected(await checkResult(verifiedResult(), REQUEST, PRODUCTION, store)).countedBy, 41n, "nothing moved");
});

test("acceptTakeover does nothing for a verdict that is not already_counted", async () => {
  const store = new MemoryNullifierStore();
  const taken = verifiedResult({ requestId: 41n }, { requestId: 41n, status: "Superseded", supersededBy: 42n });
  const accepted = await checkResult(verifiedResult(), REQUEST, PRODUCTION, store);
  assert.equal(await acceptTakeover(accepted, taken, REQUEST, store), false);
  const notYet = await checkResult(undefined, REQUEST, PRODUCTION, store);
  assert.equal(await acceptTakeover(notYet, taken, REQUEST, store), false);
});

test("the registry in the store's key is the canonical text of a canister id: another spelling of it is refused, and counts nothing", async () => {
  const claimed: CountedIn[] = [];
  const store = new MemoryNullifierStore();
  const recording: NullifierStore = {
    async claim(counted, requestId) {
      claimed.push(counted);
      return store.claim(counted, requestId);
    },
    reassign: (counted, from, to) => store.reassign(counted, from, to),
  };
  assert.equal((await checkResult(verifiedResult(), REQUEST, PRODUCTION, recording)).ok, true);
  assert.deepEqual(claimed.map((counted) => counted.registry), [REGISTRY]);

  const spellings = {
    "upper case": REGISTRY.toUpperCase(),
    "without dashes": REGISTRY.replaceAll("-", ""),
    "dashes in other places": "ryjl3-tyaaaaaaaa-aaaba-cai",
    "blanks around it": ` ${REGISTRY} `,
    "a JSON principal": JSON.stringify({ __principal__: REGISTRY }),
    "not a canister id": "club",
    "nothing": "",
  };
  for (const [what, registry] of Object.entries(spellings)) {
    const byHand: ExpectedRequest = { ...REQUEST, requestId: 43n, registry };
    await assert.rejects(checkResult(verifiedResult({ requestId: 43n }, { requestId: 43n }), byHand, PRODUCTION, recording), Error, what);
  }
  assert.equal(claimed.length, 1, "no other spelling reached the store");
  assert.equal(await store.claim({ registry: REGISTRY, scope: "club", nullifier: toHex(verified().nullifier) }, 99n), 42n, "so the passport is counted once, under the first request");
});
