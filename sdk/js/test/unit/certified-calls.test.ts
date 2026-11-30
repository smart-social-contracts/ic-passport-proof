// The client takes no answer on trust: every call is a replicated call, and its certificate must verify against the root
// key the client was given (the IC mainnet's if none). Here a hostile node on 127.0.0.1 answers with forged results, with
// no network involved. See test/fake-node.ts for what the node does and how the control works.
import assert from "node:assert/strict";
import { test } from "node:test";
import { IDL } from "@icp-sdk/core/candid";
import { Cbor, requestIdOf as libraryRequestIdOf } from "@icp-sdk/core/agent";
import { Principal } from "@icp-sdk/core/principal";
import { CreateRequestResultIdl, RequestResultIdl, StatusIdl } from "../../src/candid.js";
import { RegistryClient } from "../../src/client.js";
import { generateIdentity } from "../../src/identity.js";
import { newNetworkKey, requestIdOf, startFakeNode, type Fault, type NetworkKey } from "../fake-node.js";
import { REGISTRY } from "../helpers.js";

const REAL = newNetworkKey(); // the network's root key, the one the client trusts
const EVIL = newNetworkKey(); // the key of a node that is not the network

const NULLIFIER = Uint8Array.from({ length: 32 }, (_, i) => i);

/** What a hostile node would like the requester to believe: a verified, production, fresh-chip result. */
function forged(method: string): Uint8Array {
  switch (method) {
    case "result":
      return IDL.encode([IDL.Opt(RequestResultIdl)], [[{
        request_id: 7n,
        status: { Verified: null },
        verified: [{ request_id: 7n, nullifier: NULLIFIER, nationality: ["DEU"], age_over: [18], expiry_checked: true, chip_auth: { aa_fresh: null }, verified_at_ns: 1n, environment: "production" }],
        superseded_by: [],
        environment: "production",
      }]]);
    case "create_request":
      return IDL.encode([CreateRequestResultIdl], [{ Ok: 7n }]);
    default:
      return IDL.encode([StatusIdl], [{ version: "9", environment: "production", test_mode: false, verifier: Principal.fromText(REGISTRY), crypto_impl: "x", documents: 0n, trust_anchors: 0n, max_attempts: 5 }]);
  }
}

async function withNode<T>(options: { signer: NetworkKey; timeSigner?: NetworkKey; advertised?: NetworkKey; fault?: Fault }, run: (url: string) => Promise<T>): Promise<T> {
  const node = await startFakeNode(REGISTRY, { ...options, reply: forged });
  try {
    return await run(node.url);
  } finally {
    await node.close();
  }
}

const clientFor = (host: string, rootKey?: NetworkKey) => new RegistryClient({ registry: REGISTRY, identity: generateIdentity(), host, rootKey: rootKey?.derHex });
const REFUSED = { message: /Certificate verification error/ };

test("the fake node's request id is the specification's, and the agent's", () => {
  // The example of the IC interface specification, "Request ids".
  const content = { request_type: "call", canister_id: Uint8Array.from([0, 0, 0, 0, 0, 0, 4, 0xd2]), method_name: "hello", arg: Uint8Array.from([0x44, 0x49, 0x44, 0x4c, 0, 0xfd, 0x2a]) };
  assert.equal(requestIdOf(content).toString("hex"), "8781291c347db32a9d8c10eb62b710fce5a93be676474c42babc74c51858f94b");
  const envelope = { ...content, sender: Uint8Array.from([4]), ingress_expiry: 1_700_000_000_000_000_000n, nonce: Uint8Array.from([1, 2, 3]) };
  assert.deepEqual(new Uint8Array(requestIdOf(Cbor.decode(Cbor.encode(envelope)) as Record<string, unknown>)), new Uint8Array(libraryRequestIdOf(envelope)));
});

test("control: a certificate signed by the key the client trusts is accepted, whatever it says", async () => {
  await withNode({ signer: EVIL }, async (url) => {
    const result = await clientFor(url, EVIL).result(7n);
    assert.equal(result?.status, "Verified");
    assert.equal(result?.verified?.environment, "production");
  });
});

// The node relays the network's genuine answer to the read of the time (anyone can fetch it), so that the client gets as
// far as the call, and forges the answer to the call with a key of its own.
test("a certificate signed by a key that is not the client's root key is refused, for every call", async () => {
  await withNode({ signer: EVIL, timeSigner: REAL }, async (url) => {
    const victim = clientFor(url, REAL);
    await assert.rejects(victim.result(7n), REFUSED);
    await assert.rejects(victim.requestInfo(7n), REFUSED);
    await assert.rejects(victim.status(), REFUSED);
    await assert.rejects(victim.createRequest({ scope: "club" }), REFUSED);
  });
});

test("a node cannot choose the client's root key: the IC mainnet's is used unless one is given, never the network's own claim", async () => {
  await withNode({ signer: EVIL, advertised: EVIL }, async (url) => {
    await assert.rejects(clientFor(url).result(7n), REFUSED);
  });
});

test("a certificate whose tree was changed after it was signed is refused, even from the trusted key", async () => {
  await withNode({ signer: EVIL, fault: "changed-after-signing" }, async (url) => {
    await assert.rejects(clientFor(url, EVIL).result(7n), REFUSED);
  });
});

test("a certificate that answers another request is not taken for the answer", async () => {
  // The client goes and asks for the state of its own request, which this node does not know: an error, not an answer.
  await withNode({ signer: EVIL, fault: "other-request" }, async (url) => {
    await assert.rejects(clientFor(url, EVIL).result(7n), { message: /HTTP request failed/ });
  });
});

test("a certificate from ten minutes ago is refused, even from the trusted key", async () => {
  await withNode({ signer: EVIL, fault: "stale" }, async (url) => {
    await assert.rejects(clientFor(url, EVIL).result(7n), { message: /more than 5 minutes in the past/ });
  });
});

// Without the time sync the agent asks for the time again for ever, so this test needs a timeout to fail at all (and
// `npm test` runs node with --test-force-exit, or the client's loop would keep the process alive after the failure):
// without them it hangs until the CI job's own timeout instead of failing.
test("a node that serves no certified time makes a plain error, not a loop", { timeout: 30_000 }, async () => {
  const node = await startFakeNode(REGISTRY, { signer: EVIL, fault: "stale", reply: forged, certifiedTime: false });
  try {
    await assert.rejects(clientFor(node.url, EVIL).result(7n), { message: /certified time/ });
  } finally {
    await node.close();
  }
});
