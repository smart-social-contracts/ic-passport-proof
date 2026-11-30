import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { IDL } from "@icp-sdk/core/candid";
import { Principal } from "@icp-sdk/core/principal";
import {
  CreateRequestResultIdl,
  RequestInfoIdl,
  RequestResultIdl,
  RequestSpecIdl,
  StatusIdl,
  toRegistryStatus,
  toRequestInfo,
  toRequestResult,
  type RawRequestResult,
  type RawVerified,
} from "../../src/candid.js";
import { fromHex, toHex } from "../../src/bytes.js";
import { canonical, typeDeclarations } from "../did.js";

const did = readFileSync(new URL("../../../../../canisters/registry/registry.did", import.meta.url), "utf8");
const declarations = typeDeclarations(did);

test("the comparison reads .did types and IDL types into the same canonical text", () => {
  assert.equal(canonical("RequestSpec", declarations), "record {expires_at_ns:nat64;mask:nat8;min_age:nat8;return_url:opt text;scope:text}");
  assert.equal(canonical("opt RequestStatus", declarations), "opt variant {Expired:null;Failed:null;Open:null;Superseded:null;Verified:null;Verifying:null}");
  assert.equal(canonical("blob", declarations), "vec nat8");
  assert.equal(canonical(RequestSpecIdl.display(), declarations), canonical("RequestSpec", declarations));
  assert.notEqual(canonical(IDL.Record({ scope: IDL.Text }).display(), declarations), canonical("RequestSpec", declarations));
});

test("every type of the SDK is the registry.did type of the same name", () => {
  const types = {
    RequestSpec: RequestSpecIdl,
    RequestResult: RequestResultIdl,
    RequestInfo: RequestInfoIdl,
    Status: StatusIdl,
    CreateRequestResult: CreateRequestResultIdl,
  };
  for (const [name, idl] of Object.entries(types)) {
    assert.ok(declarations.has(name), `registry.did has no type ${name}`);
    assert.equal(canonical(idl.display(), declarations), canonical(name, declarations), name);
  }
});

test("the methods the SDK calls are declared in registry.did with the types the SDK uses", () => {
  for (const signature of [
    '"create_request" : (RequestSpec) -> (CreateRequestResult);',
    '"request_info" : (nat64) -> (opt RequestInfo) query;',
    '"result" : (nat64) -> (opt RequestResult) query;',
    '"status" : () -> (Status) query;',
  ]) {
    assert.ok(did.includes(signature), signature);
  }
});

// The expected bytes were worked out outside this library: the field hashes sorted, the type table, the values, from the
// Candid specification, by a small second encoder that is not kept in the repository. It first reproduced, for the
// registry's first interface (no `return_url`), the very bytes that this test held before and that the Python
// requester's own encoder had given, and the cases below add the optional field.
test("a create_request argument encodes to the bytes the reference encoder gives", () => {
  const spec = { scope: "club-membership", mask: 11, min_age: 18, expires_at_ns: 1_700_000_000_000_000_000n, return_url: [] };
  assert.equal(
    toHex(IDL.encode([RequestSpecIdl], [spec])),
    "4449444c026e716c05d2f895aa047bec81d9c2047b94e3e5c60771c6c2b7be0e78a0dae8830f000101120b0f636c75622d6d656d6265727368697000002a36fe9c971700",
  );
  assert.equal(
    toHex(IDL.encode([RequestSpecIdl], [{ ...spec, return_url: ["https://service.example/done?r=1"] }])),
    "4449444c026e716c05d2f895aa047bec81d9c2047b94e3e5c60771c6c2b7be0e78a0dae8830f000101120b0f636c75622d6d656d6265727368697000002a36fe9c9717012068747470733a2f2f736572766963652e6578616d706c652f646f6e653f723d31",
  );
  assert.equal(
    toHex(IDL.encode([RequestSpecIdl], [{ scope: "é", mask: 0, min_age: 0, expires_at_ns: 1n, return_url: [] }])),
    "4449444c026e716c05d2f895aa047bec81d9c2047b94e3e5c60771c6c2b7be0e78a0dae8830f000101000002c3a9010000000000000000",
  );
  assert.equal(toHex(IDL.encode([IDL.Nat64], [1n << 62n])), "4449444c0001780000000000000040");
});

const NULLIFIER = Uint8Array.from({ length: 32 }, (_, i) => 255 - i);

const RAW_VERIFIED: RawVerified = {
  request_id: 7n,
  nullifier: NULLIFIER,
  nationality: ["DEU"],
  age_over: [18],
  expiry_checked: true,
  chip_auth: { aa_fresh: null },
  verified_at_ns: 1_700_000_000_000_000_000n,
  environment: "production",
};

function rawResult(): RawRequestResult {
  return { request_id: 7n, status: { Verified: null }, verified: [RAW_VERIFIED], superseded_by: [], environment: "production" };
}

test("a verified result reads back through Candid into the SDK's types", () => {
  const reply = IDL.encode([IDL.Opt(RequestResultIdl)], [[rawResult()]]);
  const [decoded] = IDL.decode([IDL.Opt(RequestResultIdl)], reply) as unknown as [[RawRequestResult]];
  assert.deepEqual(toRequestResult(decoded[0]), {
    requestId: 7n,
    status: "Verified",
    environment: "production",
    verified: {
      requestId: 7n,
      nullifier: NULLIFIER,
      nationality: "DEU",
      ageOver: 18,
      expiryChecked: true,
      chipAuth: "aa_fresh",
      verifiedAtNs: 1_700_000_000_000_000_000n,
      environment: "production",
    },
  });
});

test("an open result has no verified part, a superseded one says by which request", () => {
  const open = { ...rawResult(), status: { Open: null }, verified: [] };
  assert.deepEqual(toRequestResult(open as RawRequestResult), { requestId: 7n, status: "Open", environment: "production" });
  const superseded = { ...rawResult(), status: { Superseded: null }, superseded_by: [9n] };
  assert.equal(toRequestResult(superseded as RawRequestResult).supersededBy, 9n);
  assert.equal(toRequestResult(superseded as RawRequestResult).verified?.chipAuth, "aa_fresh");
});

test("a result without the optional facts leaves them out", () => {
  const raw = rawResult();
  raw.verified = [{ ...RAW_VERIFIED, nationality: [], age_over: [], expiry_checked: false, chip_auth: { none_unsupported: null } }];
  const result = toRequestResult(raw);
  assert.equal("nationality" in (result.verified ?? {}), false);
  assert.equal("ageOver" in (result.verified ?? {}), false);
  assert.equal(result.verified?.chipAuth, "none_unsupported");
});

test("request_info and status are mapped to the SDK's types", () => {
  const registry = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai");
  const requester = Principal.fromText("aaaaa-aa");
  const raw = {
    request_id: 5n,
    registry,
    requester,
    scope: "club",
    scope_id: fromHex("00".repeat(32)),
    mask: 1 | 2 | 8,
    min_age: 21,
    expires_at_ns: 2n,
    created_at_ns: 1n,
    nonce: fromHex("11".repeat(32)),
    query_hash: fromHex("22".repeat(32)),
    binding: fromHex("33".repeat(32)),
    aa_challenge: fromHex("44".repeat(8)),
    status: { Open: null },
    attempts: 0,
    max_attempts: 5,
    environment: "test",
    return_url: ["https://service.example/done"] as [string],
  };
  const info = toRequestInfo(raw);
  assert.equal(info.returnUrl, "https://service.example/done");
  assert.equal("returnUrl" in toRequestInfo({ ...raw, return_url: [] }), false, "a request without a link has no field");
  assert.deepEqual(info.query, { nationality: true, minAge: 21, requireFreshAa: true });
  assert.equal(info.registry, "ryjl3-tyaaa-aaaaa-aaaba-cai");
  assert.equal(info.requester, "aaaaa-aa");
  assert.equal(info.status, "Open");
  assert.equal(info.environment, "test");

  const status = toRegistryStatus({
    version: "1.2.3",
    environment: "test",
    test_mode: true,
    verifier: registry,
    crypto_impl: "native",
    documents: 3n,
    trust_anchors: 4n,
    max_attempts: 5,
  });
  assert.deepEqual(status, {
    version: "1.2.3",
    environment: "test",
    testMode: true,
    verifier: "ryjl3-tyaaa-aaaaa-aaaba-cai",
    cryptoImpl: "native",
    documents: 3n,
    trustAnchors: 4n,
    maxAttempts: 5,
  });
});
