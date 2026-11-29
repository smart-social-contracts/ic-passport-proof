import { toHex } from "./bytes.js";
import type { ChipAuth, Query, RequestResult } from "./types.js";

/** What you asked for: the `IssuedRequest` that `createRequest` returned has all of it, and so has `expectedRequest`. */
export interface ExpectedRequest {
  /** The registry canister id, as text. An identifier is only comparable inside one registry. */
  registry: string;
  requestId: bigint;
  scope: string;
  query: Query;
}

export interface ResultPolicy {
  /**
   * Which registry environment you accept. "production" for real verifications. A registry in test mode answers
   * "test", with synthetic trust anchors: such a result is never a real verification. Anything else is refused.
   */
  environment: "production" | "test";
  /**
   * The weakest chip authentication you accept: "aa_fresh" (the chip signed this request's challenge) or "any".
   * Anything but "aa_fresh" can be made by whoever holds a copy of the chip data. A request that asked for fresh
   * Active Authentication (`requireFreshAa`) needs "aa_fresh" whatever you say here. Anything else is refused.
   */
  chipAuth: "aa_fresh" | "any";
}

/** Where a passport is counted: an identifier means something only for one registry, requester and scope. */
export interface CountedIn {
  registry: string;
  scope: string;
  /** 64 hex digits. */
  nullifier: string;
}

/**
 * Your own record of the passports you have counted, so that one passport counts once per scope. Keep it where your
 * accounts are (a unique index on registry, scope and nullifier is enough), so that two different requests with one
 * passport cannot both be counted, even at the same moment.
 */
export interface NullifierStore {
  /**
   * Records, in one atomic step, that `requestId` counts the passport in `counted`, unless a request already does.
   * Returns the request that counts it: `requestId` if it was free or already this request's.
   */
  claim(counted: CountedIn, requestId: bigint): Promise<bigint>;
}

/** A store in memory, for tests and for one process: it forgets everything when the process ends. */
export class MemoryNullifierStore implements NullifierStore {
  private readonly counted = new Map<string, bigint>();

  async claim({ registry, scope, nullifier }: CountedIn, requestId: bigint): Promise<bigint> {
    const key = JSON.stringify([registry, scope, nullifier]);
    const first = this.counted.get(key) ?? requestId;
    this.counted.set(key, first);
    return first;
  }
}

/** The facts to act on, from a result that passed every check. */
export interface AcceptedFacts {
  requestId: bigint;
  /** The document's identifier for this registry, requester and scope, as 64 hex digits: use it as the account key. */
  nullifier: string;
  nationality?: string;
  ageOver?: number;
  chipAuth: ChipAuth;
  verifiedAtNs: bigint;
}

export type Rejection =
  | "not_verified" // no answer yet, expired, failed, or no such request
  | "superseded" // a later request with fresh Active Authentication took the identifier over
  | "wrong_request" // the answer is for another request
  | "wrong_environment" // "test" where "production" is needed, or the other way round
  | "chip_auth_too_weak"
  | "fact_missing" // the registry did not show something that was asked
  | "already_counted"; // this passport was already counted in this scope, under another request

export type Verdict =
  | { ok: true; facts: AcceptedFacts }
  | { ok: false; reason: Rejection; detail: string; supersededBy?: bigint; countedBy?: bigint };

const reject = (reason: Rejection, detail: string, more: { supersededBy?: bigint; countedBy?: bigint } = {}): Verdict => ({
  ok: false,
  reason,
  detail,
  ...more,
});

/** A policy that is not exactly one of the values is a bug of the caller, and a lax reading of it would accept too much. */
function checkPolicy(policy: ResultPolicy): void {
  if (policy.environment !== "production" && policy.environment !== "test") {
    throw new TypeError(`policy.environment must be "production" or "test", not ${JSON.stringify(policy.environment)}`);
  }
  if (policy.chipAuth !== "aa_fresh" && policy.chipAuth !== "any") {
    throw new TypeError(`policy.chipAuth must be "aa_fresh" or "any", not ${JSON.stringify(policy.chipAuth)}`);
  }
}

/**
 * Checks a result the way the requester must before it acts on it. The order matters: the identifier is recorded in
 * `store` only if everything else passed, so a result that fails a check does not use up the passport. Throws a
 * TypeError if `policy` is not exactly what `ResultPolicy` allows.
 *
 * Two different requests with one passport in one scope cannot both pass. The same request passes every time you ask
 * (so that a retry, or a status page that polls, is safe), which means that **what you do on `ok` must be safe to
 * repeat**: set a flag, never add a vote. And take the request from your own record of who asked (their session),
 * never from an id the browser sends, or anyone can be credited with someone else's proof.
 *
 * One case is left to you: when a later proof with fresh Active Authentication takes an identifier over, the older
 * request is Superseded and the newer one comes back `already_counted` (`countedBy` is the older request). Fetch the
 * older result (`client.result(countedBy)`), and only if `isTakeover` says that it was taken over by this request, move
 * your record to the newer request, so that the document counts once.
 */
export async function checkResult(
  result: RequestResult | undefined,
  request: ExpectedRequest,
  policy: ResultPolicy,
  store: NullifierStore,
): Promise<Verdict> {
  checkPolicy(policy);
  if (result === undefined) return reject("not_verified", "the registry has no such request, or it is not yours, or it was deleted");
  if (result.requestId !== request.requestId) return reject("wrong_request", `the result is for request ${result.requestId}, not ${request.requestId}`);
  if (result.status === "Superseded" || result.supersededBy !== undefined) {
    return reject("superseded", "a later proof of this document took its identifier over", { supersededBy: result.supersededBy });
  }
  if (result.status !== "Verified" || result.verified === undefined) return reject("not_verified", `the request is ${result.status}`);

  const verified = result.verified;
  if (verified.requestId !== request.requestId) return reject("wrong_request", `the proof is for request ${verified.requestId}, not ${request.requestId}`);
  if (result.environment !== policy.environment || verified.environment !== policy.environment) {
    return reject("wrong_environment", `the registry answered "${verified.environment}", you accept "${policy.environment}"`);
  }
  if ((policy.chipAuth === "aa_fresh" || request.query.requireFreshAa) && verified.chipAuth !== "aa_fresh") {
    return reject("chip_auth_too_weak", `chip authentication is ${verified.chipAuth}, not aa_fresh`);
  }
  const missing = missingFact(request.query, verified);
  if (missing !== undefined) return reject("fact_missing", missing);
  if (verified.nullifier.length !== 32) return reject("fact_missing", "the nullifier is not 32 bytes");

  const nullifier = toHex(verified.nullifier);
  const countedBy = await store.claim({ registry: request.registry, scope: request.scope, nullifier }, request.requestId);
  if (countedBy !== request.requestId) {
    return reject("already_counted", `this passport is already counted in scope "${request.scope}" under request ${countedBy}`, { countedBy });
  }
  const facts: AcceptedFacts = { requestId: request.requestId, nullifier, chipAuth: verified.chipAuth, verifiedAtNs: verified.verifiedAtNs };
  if (verified.nationality !== undefined) facts.nationality = verified.nationality;
  if (verified.ageOver !== undefined) facts.ageOver = verified.ageOver;
  return { ok: true, facts };
}

/**
 * Whether `older`, the certified result of the request that your store counts the passport under, says that it was
 * taken over by request `newerRequestId`: the check to make before moving a record after `already_counted`.
 */
export function isTakeover(older: RequestResult | undefined, olderRequestId: bigint, newerRequestId: bigint): boolean {
  return older !== undefined && older.requestId === olderRequestId && older.status === "Superseded" && older.supersededBy === newerRequestId;
}

/** Whether the proof shows everything the request asked for; the registry enforces it, and a requester checks it anyway. */
function missingFact(query: Query, verified: NonNullable<RequestResult["verified"]>): string | undefined {
  if (query.nationality && verified.nationality?.length !== 3) return "the nationality was asked for and is not there";
  if (query.minAge !== undefined && (verified.ageOver === undefined || verified.ageOver < query.minAge)) {
    return `an age of at least ${query.minAge} was asked for and is not shown`;
  }
  if (query.notExpired && !verified.expiryChecked) return "that the document is not expired was asked for and is not shown";
  return undefined;
}
