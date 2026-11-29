import type { Query } from "./types.js";

// The query mask of protocol section 4.
export const MASK_NATIONALITY = 1;
export const MASK_AGE = 2;
export const MASK_NOT_EXPIRED = 4;
export const MASK_REQUIRE_AA = 8;

// The registry's limits (canisters/registry, docs/INTEGRATING.md): it refuses anything outside them.
export const MAX_MIN_AGE = 150;
export const MAX_SCOPE_BYTES = 256;
export const MAX_EXPIRY_SECONDS = 24 * 3600;

/** The `mask` and `min_age` of a `create_request` call. Throws if the query is one the registry would refuse. */
export function queryToMask(query: Query): { mask: number; minAge: number } {
  let mask = 0;
  if (query.nationality) mask |= MASK_NATIONALITY;
  if (query.notExpired) mask |= MASK_NOT_EXPIRED;
  if (query.requireFreshAa) mask |= MASK_REQUIRE_AA;
  if (query.minAge === undefined) return { mask, minAge: 0 };
  if (!Number.isInteger(query.minAge) || query.minAge < 1 || query.minAge > MAX_MIN_AGE) {
    throw new RangeError(`minAge must be a whole number from 1 to ${MAX_MIN_AGE}`);
  }
  return { mask: mask | MASK_AGE, minAge: query.minAge };
}

/** The query that a `mask` and `min_age` stand for. */
export function maskToQuery(mask: number, minAge: number): Query {
  const query: Query = {};
  if (mask & MASK_NATIONALITY) query.nationality = true;
  if (mask & MASK_AGE) query.minAge = minAge;
  if (mask & MASK_NOT_EXPIRED) query.notExpired = true;
  if (mask & MASK_REQUIRE_AA) query.requireFreshAa = true;
  return query;
}

export function checkScope(scope: string): void {
  const bytes = new TextEncoder().encode(scope).length;
  if (bytes < 1 || bytes > MAX_SCOPE_BYTES) throw new RangeError(`scope must be 1 to ${MAX_SCOPE_BYTES} bytes of UTF-8`);
}
