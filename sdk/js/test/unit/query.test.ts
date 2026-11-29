import assert from "node:assert/strict";
import { test } from "node:test";
import { checkScope, maskToQuery, queryToMask } from "../../src/query.js";

test("the mask bits are those of protocol section 4", () => {
  assert.deepEqual(queryToMask({}), { mask: 0, minAge: 0 });
  assert.deepEqual(queryToMask({ nationality: true }), { mask: 1, minAge: 0 });
  assert.deepEqual(queryToMask({ minAge: 18 }), { mask: 2, minAge: 18 });
  assert.deepEqual(queryToMask({ notExpired: true }), { mask: 4, minAge: 0 });
  assert.deepEqual(queryToMask({ requireFreshAa: true }), { mask: 8, minAge: 0 });
  assert.deepEqual(queryToMask({ nationality: true, minAge: 18, notExpired: true, requireFreshAa: true }), { mask: 15, minAge: 18 });
  assert.deepEqual(queryToMask({ nationality: false, notExpired: false }), { mask: 0, minAge: 0 });
});

test("an age outside 1 to 150 is refused, as the registry refuses it", () => {
  for (const minAge of [0, -1, 151, 1.5, NaN]) assert.throws(() => queryToMask({ minAge }), RangeError, String(minAge));
  assert.equal(queryToMask({ minAge: 150 }).minAge, 150);
  assert.equal(queryToMask({ minAge: 1 }).minAge, 1);
});

test("a mask and an age stand for the query they came from", () => {
  for (const query of [{}, { nationality: true }, { minAge: 65, notExpired: true }, { nationality: true, minAge: 18, notExpired: true, requireFreshAa: true }]) {
    const { mask, minAge } = queryToMask(query);
    assert.deepEqual(maskToQuery(mask, minAge), query);
  }
});

test("a scope is 1 to 256 bytes of UTF-8", () => {
  checkScope("a");
  checkScope("a".repeat(256));
  checkScope("é".repeat(128));
  assert.throws(() => checkScope(""), RangeError);
  assert.throws(() => checkScope("a".repeat(257)), RangeError);
  assert.throws(() => checkScope("é".repeat(129)), RangeError);
});
