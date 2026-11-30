import assert from "node:assert/strict";
import { mock, test } from "node:test";
import type { HttpAgent } from "@icp-sdk/core/agent";
import { AnonymousIdentity } from "@icp-sdk/core/agent";
import { IDL } from "@icp-sdk/core/candid";
import { Principal } from "@icp-sdk/core/principal";
import { CreateRequestResultIdl, RequestInfoIdl, RequestResultIdl, RequestSpecIdl, StatusIdl } from "../../src/candid.js";
import { RegistryClient, RegistryRefused } from "../../src/client.js";
import { generateIdentity } from "../../src/identity.js";
import type { RequestResult } from "../../src/types.js";
import { REGISTRY } from "../helpers.js";

type UpdateFields = { methodName: string; arg: Uint8Array };

/**
 * A client whose calls never leave the process: `answer` gets each call and returns the reply the registry would, and the
 * network's time is learnt without asking. (test/unit/certified-calls.test.ts has the client talk to a node.)
 */
function clientWith(answer: (call: UpdateFields) => Uint8Array) {
  const client = new RegistryClient({ registry: REGISTRY, identity: generateIdentity() });
  const calls: UpdateFields[] = [];
  const agent = (client as unknown as { agent: HttpAgent }).agent;
  mock.method(agent, "syncTime", async () => {});
  mock.method(agent, "hasSyncedTime", () => true);
  mock.method(agent, "update", async (_canister: unknown, fields: UpdateFields) => {
    calls.push(fields);
    return { reply: answer(fields) };
  });
  return { client, calls, agent };
}

const NOW_MS = 1_700_000_000_000;

test("createRequest sends the query as a mask and an age, with the expiry from now, and returns the link", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW_MS });
  const { client, calls } = clientWith(() => IDL.encode([CreateRequestResultIdl], [{ Ok: 4242n }]));
  const request = await client.createRequest({ scope: "club", nationality: true, minAge: 18, notExpired: true, requireFreshAa: true, expiresInSeconds: 600 });

  assert.equal(calls.length, 1);
  assert.equal(calls[0].methodName, "create_request");
  const [spec] = IDL.decode([RequestSpecIdl], calls[0].arg) as [{ scope: string; mask: number; min_age: number; expires_at_ns: bigint; return_url: [] | [string] }];
  assert.deepEqual(spec, { scope: "club", mask: 15, min_age: 18, expires_at_ns: BigInt(NOW_MS + 600_000) * 1_000_000n, return_url: [] });
  assert.deepEqual(request, {
    registry: REGISTRY,
    requestId: 4242n,
    scope: "club",
    query: { nationality: true, minAge: 18, notExpired: true, requireFreshAa: true },
    expiresAtNs: BigInt(NOW_MS + 600_000) * 1_000_000n,
    link: `ipp://request?c=${REGISTRY}&r=4242`,
  });
});

test("createRequest sends the return link when given one, and it is not part of the query", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW_MS });
  const { client, calls } = clientWith(() => IDL.encode([CreateRequestResultIdl], [{ Ok: 9n }]));
  const request = await client.createRequest({ scope: "club", minAge: 18, returnUrl: "https://service.example/done?r=1" });
  const [spec] = IDL.decode([RequestSpecIdl], calls[0].arg) as [{ return_url: [] | [string]; mask: number }];
  assert.deepEqual(spec.return_url, ["https://service.example/done?r=1"]);
  assert.equal(spec.mask, 2);
  assert.deepEqual(request.query, { minAge: 18 });
});

test("a return link the registry refuses is a RegistryRefused with its reason", async () => {
  const { client } = clientWith(() => IDL.encode([CreateRequestResultIdl], [{ Err: "return_url must start with https://" }]));
  await assert.rejects(client.createRequest({ scope: "club", returnUrl: "http://service.example/" }), (error: Error) => error instanceof RegistryRefused && /https/.test(error.message));
});

test("createRequest counts the expiry from the network's clock, not the machine's", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW_MS });
  const { client, agent } = clientWith(() => IDL.encode([CreateRequestResultIdl], [{ Ok: 1n }]));
  mock.method(agent, "getTimeDiffMsecs", () => 7000); // the machine's clock is 7 seconds behind
  const request = await client.createRequest({ scope: "club", expiresInSeconds: 60 });
  assert.equal(request.expiresAtNs, BigInt(NOW_MS + 7000 + 60_000) * 1_000_000n);
});

test("a network that gives no certified time is a plain error, and the next call asks again", async () => {
  const { client, agent } = clientWith(() => IDL.encode([IDL.Opt(RequestResultIdl)], [[]]));
  let synced = false;
  mock.method(agent, "hasSyncedTime", () => synced);
  await assert.rejects(client.result(1n), /certified time/);
  await assert.rejects(client.createRequest({ scope: "club" }), /certified time/);
  synced = true;
  assert.equal(await client.result(1n), undefined);
});

test("createRequest expires after 15 minutes unless told otherwise", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW_MS });
  const { client } = clientWith(() => IDL.encode([CreateRequestResultIdl], [{ Ok: 1n }]));
  const request = await client.createRequest({ scope: "club" });
  assert.equal(request.expiresAtNs, BigInt(NOW_MS + 15 * 60_000) * 1_000_000n);
});

test("createRequest turns the registry's Err into RegistryRefused, with its words", async () => {
  const { client } = clientWith(() => IDL.encode([CreateRequestResultIdl], [{ Err: "rate limit: at most 120 requests per minute per requester" }]));
  await assert.rejects(client.createRequest({ scope: "club" }), (error: Error) => error instanceof RegistryRefused && /rate limit/.test(error.message));
});

test("createRequest refuses, before any call, what the registry would refuse", async () => {
  const { client, calls } = clientWith(() => assert.fail("no call expected"));
  await assert.rejects(client.createRequest({ scope: "" }), RangeError);
  await assert.rejects(client.createRequest({ scope: "a".repeat(257) }), RangeError);
  await assert.rejects(client.createRequest({ scope: "club", minAge: 0 }), RangeError);
  await assert.rejects(client.createRequest({ scope: "club", expiresInSeconds: 0 }), RangeError);
  await assert.rejects(client.createRequest({ scope: "club", expiresInSeconds: 86401 }), RangeError);
  await assert.rejects(client.createRequest({ scope: "club", expiresInSeconds: NaN }), RangeError);
  assert.equal(calls.length, 0);
});

test("a registry given in the JSON form of Principal.fromText is refused", () => {
  assert.throws(() => new RegistryClient({ registry: `{"__principal__":"${REGISTRY}"}`, identity: generateIdentity() }), RangeError);
});

test("a client needs an identity of its own", () => {
  assert.throws(() => new RegistryClient({ registry: REGISTRY, identity: new AnonymousIdentity() }), /anonymous/);
});

test("the requester principal is the identity's", () => {
  const identity = generateIdentity();
  assert.equal(new RegistryClient({ registry: REGISTRY, identity }).requester, identity.getPrincipal().toText());
});

function reply(status: "Open" | "Verified" | "Expired", id = 5n) {
  return () => IDL.encode([IDL.Opt(RequestResultIdl)], [[{ request_id: id, status: { [status]: null }, verified: [], superseded_by: [], environment: "production" }]]);
}

test("result and status ask the registry and read its replies", async () => {
  const { client, calls } = clientWith((call) =>
    call.methodName === "result"
      ? reply("Open", (IDL.decode([IDL.Nat64], call.arg)[0] as bigint))()
      : IDL.encode([StatusIdl], [{ version: "1", environment: "test", test_mode: true, verifier: somePrincipal(), crypto_impl: "x", documents: 0n, trust_anchors: 0n, max_attempts: 5 }]),
  );
  assert.deepEqual(await client.result(5n), { requestId: 5n, status: "Open", environment: "production" });
  assert.equal((await client.status()).environment, "test");
  assert.deepEqual(calls.map((c) => c.methodName), ["result", "status"]);
});

function somePrincipal() {
  return generateIdentity().getPrincipal();
}

test("result is undefined when the registry has no such request", async () => {
  const { client } = clientWith(() => IDL.encode([IDL.Opt(RequestResultIdl)], [[]]));
  assert.equal(await client.result(5n), undefined);
});

test("waitForResult asks again until the request is answered", async () => {
  let asked = 0;
  const { client } = clientWith(() => reply(++asked < 3 ? "Open" : "Expired")());
  const answer = await client.waitForResult(5n, { pollMs: 1, timeoutMs: 10_000 });
  assert.equal(answer?.status, "Expired");
  assert.equal(asked, 3);
});

test("waitForResult stops at once on every final status, and when there is no such request", async () => {
  for (const status of ["Verified", "Expired"] as const) {
    let asked = 0;
    const { client } = clientWith(() => (asked++, reply(status)()));
    assert.equal((await client.waitForResult(5n, { pollMs: 1 }))?.status, status);
    assert.equal(asked, 1);
  }
  const { client } = clientWith(() => IDL.encode([IDL.Opt(RequestResultIdl)], [[]]));
  assert.equal(await client.waitForResult(5n, { pollMs: 1 }), undefined);
});

test("waitForResult gives the last answer, still Open, when the time is up; with 0 it asks once", async () => {
  let asked = 0;
  const { client } = clientWith(() => (asked++, reply("Open")()));
  const answer: RequestResult | undefined = await client.waitForResult(5n, { pollMs: 5, timeoutMs: 40 });
  assert.equal(answer?.status, "Open");
  assert.ok(asked >= 2 && asked <= 10, `asked ${asked} times`);
  asked = 0;
  await client.waitForResult(5n, { timeoutMs: 0 });
  assert.equal(asked, 1);
});

test("waitForResult stops when it is aborted", async () => {
  const { client } = clientWith(reply("Open"));
  const controller = new AbortController();
  const waiting = client.waitForResult(5n, { pollMs: 10_000, timeoutMs: 60_000, signal: controller.signal });
  setTimeout(() => controller.abort(new Error("stop")), 20);
  await assert.rejects(waiting, /stop/);
  await assert.rejects(client.waitForResult(5n, { signal: AbortSignal.abort(new Error("already")) }), /already/);
});

function infoReply(changes: Record<string, unknown>) {
  const info = {
    request_id: 5n,
    registry: Principal.fromText(REGISTRY),
    requester: Principal.fromText("aaaaa-aa"),
    scope: "club",
    scope_id: new Uint8Array(32),
    mask: 1 | 2,
    min_age: 18,
    expires_at_ns: 2n,
    created_at_ns: 1n,
    nonce: new Uint8Array(32),
    query_hash: new Uint8Array(32),
    binding: new Uint8Array(32),
    aa_challenge: new Uint8Array(8),
    status: { Open: null },
    attempts: 0,
    max_attempts: 5,
    environment: "production",
    return_url: [],
    ...changes,
  };
  return IDL.encode([IDL.Opt(RequestInfoIdl)], [[info]]);
}

test("expectedRequest is what the registry holds, for a request that is yours", async () => {
  const identity = generateIdentity();
  const client = new RegistryClient({ registry: REGISTRY, identity });
  const agent = (client as unknown as { agent: HttpAgent }).agent;
  mock.method(agent, "syncTime", async () => {});
  mock.method(agent, "hasSyncedTime", () => true);
  mock.method(agent, "update", async () => ({ reply: infoReply({ requester: identity.getPrincipal() }) }));
  assert.deepEqual(await client.expectedRequest(5n), { registry: REGISTRY, requestId: 5n, scope: "club", query: { nationality: true, minAge: 18 } });
});

test("expectedRequest is undefined for another requester's request, another request, or none", async () => {
  const identity = generateIdentity();
  const client = new RegistryClient({ registry: REGISTRY, identity });
  const agent = (client as unknown as { agent: HttpAgent }).agent;
  const answers: Uint8Array[] = [
    infoReply({}), // made by aaaaa-aa
    infoReply({ requester: identity.getPrincipal(), request_id: 6n }),
    infoReply({ requester: identity.getPrincipal(), registry: Principal.fromText("aaaaa-aa") }),
    IDL.encode([IDL.Opt(RequestInfoIdl)], [[]]),
  ];
  mock.method(agent, "syncTime", async () => {});
  mock.method(agent, "hasSyncedTime", () => true);
  mock.method(agent, "update", async () => ({ reply: answers.shift() }));
  for (let i = 0; i < 4; i++) assert.equal(await client.expectedRequest(5n), undefined, `case ${i}`);
});
