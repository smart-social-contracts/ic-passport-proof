import assert from "node:assert/strict";
import { test } from "node:test";
import { buildDeepLink, canisterText, parseDeepLink } from "../../src/link.js";
import { REGISTRY } from "../helpers.js";

test("a link has the form of protocol section 9", () => {
  assert.equal(buildDeepLink(REGISTRY, 42n), `ipp://request?c=${REGISTRY}&r=42`);
  assert.equal(buildDeepLink(REGISTRY, 42), `ipp://request?c=${REGISTRY}&r=42`);
  assert.equal(buildDeepLink(REGISTRY, "9223372036854775807"), `ipp://request?c=${REGISTRY}&r=9223372036854775807`);
});

test("a link reads back to what it was built from", () => {
  assert.deepEqual(parseDeepLink(buildDeepLink(REGISTRY, 123456789012345678n)), { registry: REGISTRY, requestId: 123456789012345678n });
});

test("a request id outside 1 to 2^63 - 1, or not a whole number, is refused", () => {
  for (const id of [0n, -1n, 1n << 63n, 1.5, NaN, "", "1x", "0x10", " 1", "01234567890123456789"]) {
    assert.throws(() => buildDeepLink(REGISTRY, id), RangeError, String(id));
  }
});

test("a canister id that is not one is refused", () => {
  for (const id of ["", "nonsense", "RYJL3-TYAAA-AAAAA-AAABA-CAI", "ryjl3-tyaaa-aaaaa-aaaba-caj"]) {
    assert.throws(() => buildDeepLink(id, 1n), Error, id);
  }
});

// Principal.fromText also reads {"__principal__": "<id>"}; a link or a configuration has no business with that.
const JSON_FORM = `{"__principal__":"${REGISTRY}"}`;

test("a canister id in the JSON form of Principal.fromText is refused, in a link and when building one", () => {
  assert.throws(() => buildDeepLink(JSON_FORM, 1n), RangeError);
  assert.equal(parseDeepLink(`ipp://request?c=${JSON_FORM}&r=1`), undefined);
  assert.equal(parseDeepLink(`ipp://request?c=${encodeURIComponent(JSON_FORM)}&r=1`), undefined);
  assert.throws(() => canisterText(JSON_FORM), RangeError);
  assert.equal(canisterText(REGISTRY), REGISTRY);
});

// The phone's own cases (app/core/.../protocol/ProtocolTest.kt): the same links are valid, the same are not.
test("a link is read as the phone reads it", () => {
  assert.deepEqual(parseDeepLink("  ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=42 "), { registry: REGISTRY, requestId: 42n });
  assert.equal(parseDeepLink("ipp://request?r=9223372036854775807&c=ryjl3-tyaaa-aaaaa-aaaba-cai")?.requestId, 9223372036854775807n);
  assert.equal(parseDeepLink("ipp://request?c=aaaaa-aa&c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=1")?.registry, REGISTRY, "the last parameter wins");
});

test("links the phone refuses are refused", () => {
  for (const link of [
    "",
    "https://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=1",
    "ipp://other?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=1",
    "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai",
    "ipp://request?r=1",
    "ipp://request?c=nonsense&r=1",
    "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=-1",
    "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=1x",
    "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=9223372036854775808",
    "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=",
    "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=0",
  ]) {
    assert.equal(parseDeepLink(link), undefined, link);
  }
});
