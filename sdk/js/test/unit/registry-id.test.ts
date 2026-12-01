import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { Principal } from "@icp-sdk/core/principal";
import { MAINNET_REGISTRY } from "../../src/index.js";

// The app answers only the registries listed in its source; the SDK's constant must be one of them, or a request made
// with it would be refused by every release build.
const knownRegistries = readFileSync(
  new URL("../../../../../app/core/src/main/kotlin/org/smartsocialcontracts/passportproof/core/KnownRegistries.kt", import.meta.url),
  "utf8",
);

test("MAINNET_REGISTRY is a canister id in its canonical form", () => {
  const principal = Principal.fromText(MAINNET_REGISTRY);
  assert.equal(principal.toText(), MAINNET_REGISTRY);
  assert.equal(principal.toUint8Array().length, 10, "a canister id is 10 bytes");
});

test("MAINNET_REGISTRY is a registry the app's release builds answer", () => {
  const listed = [...knownRegistries.matchAll(/^\s*"([a-z0-9-]+)",/gm)].map((match) => match[1]);
  assert.ok(listed.length > 0, "KnownRegistries.kt lists no registry");
  assert.ok(listed.includes(MAINNET_REGISTRY), `KnownRegistries.kt lists ${listed.join(", ")}, not ${MAINNET_REGISTRY}`);
});
