import assert from "node:assert/strict";
import { createPrivateKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { test } from "node:test";
import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";
import { generateIdentity, identityFromPem, identityToPem } from "../../src/identity.js";

const MESSAGE = new TextEncoder().encode("a message");

test("a key that OpenSSL (Node's crypto) wrote is read, and signs what its public key verifies", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const pem = privateKey.export({ type: "pkcs8", format: "pem" }) as string;
  const identity = identityFromPem(pem);
  const signature = new Uint8Array(await identity.sign(MESSAGE));
  assert.ok(verify(null, MESSAGE, publicKey, signature));
  const der = publicKey.export({ type: "spki", format: "der" });
  assert.deepEqual(new Uint8Array(identity.getPublicKey().toDer()), new Uint8Array(der));
});

test("a key written by identityToPem is read by OpenSSL (Node's crypto) and by identityFromPem", async () => {
  const identity = generateIdentity();
  const pem = identityToPem(identity);
  assert.match(pem, /^-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+/=]{64}\n-----END PRIVATE KEY-----\n$/);
  const signature = sign(null, MESSAGE, createPrivateKey(pem));
  assert.ok(Ed25519KeyIdentity.verify(signature, MESSAGE, identity.getPublicKey().toRaw()));
  assert.equal(identityFromPem(pem).getPrincipal().toText(), identity.getPrincipal().toText());
});

test("the version 2 form that dfx writes (the public key follows the seed) is read", () => {
  const identity = generateIdentity();
  const seed = Buffer.from(identityToPem(identity).split("\n")[1], "base64").subarray(16, 48);
  const raw = identity.getPublicKey().toRaw();
  const v2 = Buffer.concat([Buffer.from("3053020101300506032b657004220420", "hex"), seed, Buffer.from("a123032100", "hex"), Buffer.from(raw)]);
  const pem = `-----BEGIN PRIVATE KEY-----\n${v2.toString("base64")}\n-----END PRIVATE KEY-----\n`;
  assert.equal(identityFromPem(pem).getPrincipal().toText(), identity.getPrincipal().toText());
});

test("text that is not an Ed25519 private key is refused", () => {
  assert.throws(() => identityFromPem(""), /Ed25519/);
  assert.throws(() => identityFromPem("not base64 !!"), /PEM/);
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  assert.throws(() => identityFromPem(privateKey.export({ type: "pkcs8", format: "pem" }) as string), /Ed25519/);
});

test("two generated identities differ", () => {
  assert.notEqual(generateIdentity().getPrincipal().toText(), generateIdentity().getPrincipal().toText());
});
