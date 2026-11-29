// Against a real local IC with the registry installed in test mode (canisters/scripts/deploy-local.sh writes the file
// that IPP_LOCAL_JSON names). Without the variable the tests are skipped. IPP_SDK_IDENTITY names a PEM file for the
// requester's key; it is made if it does not exist. Nothing here can answer a request: that takes a phone's proof.
import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import { checkResult, MemoryNullifierStore } from "../../src/check.js";
import { RegistryClient } from "../../src/client.js";
import { generateIdentity, identityFromPem, identityToPem } from "../../src/identity.js";
import { parseDeepLink } from "../../src/link.js";

const localJson = process.env.IPP_LOCAL_JSON;
const skip = localJson === undefined ? "IPP_LOCAL_JSON is not set" : false;
const local = localJson === undefined ? { gateway: "", registry: "", root_key: "" } : (JSON.parse(readFileSync(localJson, "utf8")) as { gateway: string; registry: string; root_key: string });

function requesterIdentity() {
  const path = process.env.IPP_SDK_IDENTITY;
  if (path === undefined) return generateIdentity();
  if (existsSync(path)) return identityFromPem(readFileSync(path, "utf8"));
  const identity = generateIdentity();
  writeFileSync(path, identityToPem(identity), { mode: 0o600 });
  return identity;
}

/** `rootKey` false leaves the key out, so the client trusts the IC mainnet's. */
function newClient(identity = requesterIdentity(), rootKey = true) {
  return new RegistryClient({ registry: local.registry, identity, host: local.gateway, rootKey: rootKey ? local.root_key : undefined });
}

test("the registry is in test mode, and says so in a certified answer", { skip }, async () => {
  const status = await newClient().status();
  assert.equal(status.environment, "test");
  assert.equal(status.testMode, true);
});

test("a request is created, read back, left open, and refused as 'not verified' by the checks", { skip }, async () => {
  const client = newClient();
  const issued = await client.createRequest({ scope: "sdk-integration", nationality: true, minAge: 18, notExpired: true, requireFreshAa: true, expiresInSeconds: 120 });

  assert.deepEqual(parseDeepLink(issued.link), { registry: local.registry, requestId: issued.requestId });
  assert.ok(issued.requestId > 0n && issued.requestId < 1n << 63n);

  const info = await client.requestInfo(issued.requestId);
  assert.ok(info);
  assert.equal(info.requester, client.requester);
  assert.equal(info.registry, local.registry);
  assert.equal(info.scope, "sdk-integration");
  assert.deepEqual(info.query, issued.query);
  assert.equal(info.expiresAtNs, issued.expiresAtNs);
  assert.equal(info.status, "Open");
  assert.equal(info.environment, "test");
  assert.equal(info.nonce.length, 32);
  assert.equal(info.binding.length, 32);
  assert.equal(info.aaChallenge.length, 8);

  const { link, expiresAtNs, ...held } = issued;
  assert.deepEqual(await client.expectedRequest(issued.requestId), held, "what the registry holds is what was asked");
  assert.ok(Math.abs(Number(expiresAtNs / 1_000_000n) - Date.now() - 120_000) < 10_000, "the expiry is two minutes from the network's now");

  const result = await client.result(issued.requestId);
  assert.deepEqual(result, { requestId: issued.requestId, status: "Open", environment: "test" });

  const waited = await client.waitForResult(issued.requestId, { timeoutMs: 3000, pollMs: 1000 });
  assert.equal(waited?.status, "Open", "nobody answered, so the wait ends with the request still open");

  const verdict = await checkResult(waited, issued, { environment: "test", chipAuth: "aa_fresh" }, new MemoryNullifierStore());
  assert.equal(verdict.ok, false);
  assert.equal(!verdict.ok && verdict.reason, "not_verified");
});

test("only the requester reads the result; anyone reads what the phone reads", { skip }, async () => {
  const client = newClient();
  const issued = await client.createRequest({ scope: "sdk-integration-privacy", expiresInSeconds: 60 });
  const stranger = newClient(generateIdentity());
  assert.equal(await stranger.result(issued.requestId), undefined);
  assert.equal(await stranger.expectedRequest(issued.requestId), undefined, "not the stranger's request");
  assert.equal((await stranger.requestInfo(issued.requestId))?.requester, client.requester);
});

test("a request that does not exist is undefined", { skip }, async () => {
  assert.equal(await newClient().requestInfo(1n), undefined);
  assert.equal(await newClient().result(1n), undefined);
});

test("an answer is refused when its certificate does not verify against the root key", { skip }, async () => {
  // Without a root key the client trusts the IC mainnet's, which did not sign this local network's answers.
  await assert.rejects(newClient(generateIdentity(), false).status(), { message: /Certificate verification error/ });
});
