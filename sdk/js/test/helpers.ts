import type { RequestResult, Verified } from "../src/index.js";

export const REGISTRY = "ryjl3-tyaaa-aaaaa-aaaba-cai";

export function verified(changes: Partial<Verified> = {}): Verified {
  return {
    requestId: 42n,
    nullifier: Uint8Array.from({ length: 32 }, (_, i) => i + 1),
    nationality: "DEU",
    ageOver: 18,
    expiryChecked: true,
    chipAuth: "aa_fresh",
    verifiedAtNs: 1_700_000_000_000_000_000n,
    environment: "production",
    ...changes,
  };
}

export function verifiedResult(changes: Partial<Verified> = {}, result: Partial<RequestResult> = {}): RequestResult {
  return { requestId: 42n, status: "Verified", verified: verified(changes), environment: "production", ...result };
}
