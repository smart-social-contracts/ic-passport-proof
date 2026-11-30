import { IDL } from "@icp-sdk/core/candid";
import type { Principal } from "@icp-sdk/core/principal";
import { maskToQuery } from "./query.js";
import type { ChipAuth, RegistryStatus, RequestInfo, RequestResult, RequestStatus, Verified } from "./types.js";

// The requester-facing part of canisters/registry/registry.did. test/unit/candid.test.ts compares every type here with
// the .did file, so a change of the registry's interface fails the tests instead of surprising a requester.

const blob = IDL.Vec(IDL.Nat8);

export const RequestSpecIdl = IDL.Record({
  scope: IDL.Text,
  mask: IDL.Nat8,
  min_age: IDL.Nat8,
  expires_at_ns: IDL.Nat64,
  return_url: IDL.Opt(IDL.Text),
});

const RequestStatusIdl = IDL.Variant({
  Open: IDL.Null,
  Verifying: IDL.Null,
  Verified: IDL.Null,
  Superseded: IDL.Null,
  Expired: IDL.Null,
  Failed: IDL.Null,
});

const ChipAuthIdl = IDL.Variant({ none_unsupported: IDL.Null, aa_fresh: IDL.Null, aa_skipped: IDL.Null });

const VerifiedIdl = IDL.Record({
  request_id: IDL.Nat64,
  nullifier: blob,
  nationality: IDL.Opt(IDL.Text),
  age_over: IDL.Opt(IDL.Nat8),
  expiry_checked: IDL.Bool,
  chip_auth: ChipAuthIdl,
  verified_at_ns: IDL.Nat64,
  environment: IDL.Text,
});

export const RequestResultIdl = IDL.Record({
  request_id: IDL.Nat64,
  status: RequestStatusIdl,
  verified: IDL.Opt(VerifiedIdl),
  superseded_by: IDL.Opt(IDL.Nat64),
  environment: IDL.Text,
});

export const RequestInfoIdl = IDL.Record({
  request_id: IDL.Nat64,
  registry: IDL.Principal,
  requester: IDL.Principal,
  scope: IDL.Text,
  scope_id: blob,
  mask: IDL.Nat8,
  min_age: IDL.Nat8,
  expires_at_ns: IDL.Nat64,
  created_at_ns: IDL.Nat64,
  nonce: blob,
  query_hash: blob,
  binding: blob,
  aa_challenge: blob,
  status: RequestStatusIdl,
  attempts: IDL.Nat32,
  max_attempts: IDL.Nat32,
  environment: IDL.Text,
  return_url: IDL.Opt(IDL.Text),
});

export const StatusIdl = IDL.Record({
  version: IDL.Text,
  environment: IDL.Text,
  test_mode: IDL.Bool,
  verifier: IDL.Principal,
  crypto_impl: IDL.Text,
  documents: IDL.Nat64,
  trust_anchors: IDL.Nat64,
  max_attempts: IDL.Nat32,
});

export const CreateRequestResultIdl = IDL.Variant({ Ok: IDL.Nat64, Err: IDL.Text });

// ---- Decoded Candid values (the shapes @icp-sdk/core/candid decodes to) and their conversion to types.ts -------------

type Opt<T> = [] | [T];
type Variant<K extends string> = { [P in K]?: null };

export interface RawVerified {
  request_id: bigint;
  nullifier: Uint8Array;
  nationality: Opt<string>;
  age_over: Opt<number>;
  expiry_checked: boolean;
  chip_auth: Variant<ChipAuth>;
  verified_at_ns: bigint;
  environment: string;
}

export interface RawRequestResult {
  request_id: bigint;
  status: Variant<RequestStatus>;
  verified: Opt<RawVerified>;
  superseded_by: Opt<bigint>;
  environment: string;
}

export interface RawRequestInfo {
  request_id: bigint;
  registry: Principal;
  requester: Principal;
  scope: string;
  scope_id: Uint8Array;
  mask: number;
  min_age: number;
  expires_at_ns: bigint;
  created_at_ns: bigint;
  nonce: Uint8Array;
  query_hash: Uint8Array;
  binding: Uint8Array;
  aa_challenge: Uint8Array;
  status: Variant<RequestStatus>;
  attempts: number;
  max_attempts: number;
  environment: string;
  return_url: Opt<string>;
}

export interface RawStatus {
  version: string;
  environment: string;
  test_mode: boolean;
  verifier: Principal;
  crypto_impl: string;
  documents: bigint;
  trust_anchors: bigint;
  max_attempts: number;
}

const caseOf = <K extends string>(variant: Variant<K>): K => Object.keys(variant)[0] as K;

function toVerified(v: RawVerified): Verified {
  const verified: Verified = {
    requestId: v.request_id,
    nullifier: Uint8Array.from(v.nullifier),
    expiryChecked: v.expiry_checked,
    chipAuth: caseOf(v.chip_auth),
    verifiedAtNs: v.verified_at_ns,
    environment: v.environment,
  };
  if (v.nationality.length) verified.nationality = v.nationality[0];
  if (v.age_over.length) verified.ageOver = v.age_over[0];
  return verified;
}

export function toRequestResult(r: RawRequestResult): RequestResult {
  const result: RequestResult = { requestId: r.request_id, status: caseOf(r.status), environment: r.environment };
  if (r.verified.length) result.verified = toVerified(r.verified[0]);
  if (r.superseded_by.length) result.supersededBy = r.superseded_by[0];
  return result;
}

export function toRequestInfo(i: RawRequestInfo): RequestInfo {
  const info: RequestInfo = {
    requestId: i.request_id,
    registry: i.registry.toText(),
    requester: i.requester.toText(),
    scope: i.scope,
    scopeId: Uint8Array.from(i.scope_id),
    query: maskToQuery(i.mask, i.min_age),
    expiresAtNs: i.expires_at_ns,
    createdAtNs: i.created_at_ns,
    nonce: Uint8Array.from(i.nonce),
    queryHash: Uint8Array.from(i.query_hash),
    binding: Uint8Array.from(i.binding),
    aaChallenge: Uint8Array.from(i.aa_challenge),
    status: caseOf(i.status),
    attempts: i.attempts,
    maxAttempts: i.max_attempts,
    environment: i.environment,
  };
  if (i.return_url.length) info.returnUrl = i.return_url[0];
  return info;
}

export function toRegistryStatus(s: RawStatus): RegistryStatus {
  return {
    version: s.version,
    environment: s.environment,
    testMode: s.test_mode,
    verifier: s.verifier.toText(),
    cryptoImpl: s.crypto_impl,
    documents: s.documents,
    trustAnchors: s.trust_anchors,
    maxAttempts: s.max_attempts,
  };
}
