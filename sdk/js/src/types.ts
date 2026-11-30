// What the registry's answers look like in TypeScript. The Candid originals are in canisters/registry/registry.did;
// candid.ts maps them to these (optional values instead of `[]`/`[x]`, strings instead of variants, camelCase names).

export type RequestStatus = "Open" | "Verifying" | "Verified" | "Superseded" | "Expired" | "Failed";

/**
 * How much the proof shows about the chip (protocol section 4):
 * - `aa_fresh`: the chip signed this request's challenge, so someone held the passport now;
 * - `aa_skipped`: the document can do Active Authentication, but this proof did not;
 * - `none_unsupported`: the document has no Active Authentication, so anyone with a copy of its chip data could have
 *   made the proof. `aa_skipped` and `none_unsupported` are equally weak.
 */
export type ChipAuth = "none_unsupported" | "aa_fresh" | "aa_skipped";

export interface Verified {
  requestId: bigint;
  /** The document's identifier for this requester and scope: 32 bytes, the same every time. */
  nullifier: Uint8Array;
  /** The 3-letter code of DG1, if the request asked for it. */
  nationality?: string;
  /** The `minAge` the proof showed, if the request asked for it. The birth date stays hidden. */
  ageOver?: number;
  /** True when the request asked for "not expired" and the proof showed it. */
  expiryChecked: boolean;
  chipAuth: ChipAuth;
  verifiedAtNs: bigint;
  /** "production", or "test" for a registry in test mode with synthetic trust anchors: never a real verification. */
  environment: string;
}

export interface RequestResult {
  requestId: bigint;
  status: RequestStatus;
  /** Set once the request is answered. */
  verified?: Verified;
  /** A later `aa_fresh` proof of the same document in the same scope took the identifier over: count it there. */
  supersededBy?: bigint;
  environment: string;
}

/** What the registry asked, as the holder's phone sees it. */
export interface Query {
  /** Disclose the 3-letter nationality code. */
  nationality?: boolean;
  /** Prove an age of at least this many years (1 to 150). The birth date stays hidden. */
  minAge?: number;
  /** Prove that the document has not expired. */
  notExpired?: boolean;
  /** Refuse any proof without fresh Active Authentication (`chipAuth` `aa_fresh`). */
  requireFreshAa?: boolean;
}

export interface RequestInfo {
  requestId: bigint;
  /** The registry canister id, as text. */
  registry: string;
  /** The principal that created the request, as text. */
  requester: string;
  scope: string;
  scopeId: Uint8Array;
  query: Query;
  expiresAtNs: bigint;
  createdAtNs: bigint;
  nonce: Uint8Array;
  queryHash: Uint8Array;
  binding: Uint8Array;
  aaChallenge: Uint8Array;
  status: RequestStatus;
  attempts: number;
  maxAttempts: number;
  environment: string;
  /** Where the requester asked the app to offer to send the holder back after an answer (https, at most 512 bytes). */
  returnUrl?: string;
}

export interface RegistryStatus {
  version: string;
  /** "production" or "test". */
  environment: string;
  testMode: boolean;
  /** The verifier canister id, as text. */
  verifier: string;
  cryptoImpl: string;
  documents: bigint;
  trustAnchors: bigint;
  maxAttempts: number;
}
