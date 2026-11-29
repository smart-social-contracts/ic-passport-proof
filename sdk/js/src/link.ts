import { Principal } from "@icp-sdk/core/principal";

// The registry draws request ids from 1 to 2^63 - 1 (protocol section 3).
const MAX_REQUEST_ID = (1n << 63n) - 1n;

export interface RequestRef {
  /** The registry canister id, as text. */
  registry: string;
  requestId: bigint;
}

/**
 * A canister id from its text form, canonical. `Principal.fromText` also reads a JSON object `{"__principal__": "..."}`,
 * which no link or configuration has any business containing, so only the plain form is let through to it.
 */
export function canisterText(text: string): string {
  if (!/^[a-z0-9-]+$/.test(text)) throw new RangeError("not a canister id");
  return Principal.fromText(text).toText();
}

function toRequestId(value: bigint | number | string): bigint {
  const text = typeof value === "string" ? value : value.toString();
  if (!/^[0-9]{1,19}$/.test(text)) throw new RangeError("a request id is a whole number from 1 to 2^63 - 1");
  const id = BigInt(text);
  if (id < 1n || id > MAX_REQUEST_ID) throw new RangeError("a request id is a whole number from 1 to 2^63 - 1");
  return id;
}

/** The link the holder's app opens (protocol section 9): `ipp://request?c=<registry>&r=<request id>`. */
export function buildDeepLink(registry: string, requestId: bigint | number | string): string {
  return `ipp://request?c=${canisterText(registry)}&r=${toRequestId(requestId)}`;
}

/**
 * Reads a link the way the phone does (app/core/.../DeepLink.kt): surrounding blanks are ignored, and the last of two
 * equal parameters wins. Returns undefined if it is not a request link.
 */
export function parseDeepLink(link: string): RequestRef | undefined {
  const prefix = "ipp://request?";
  const text = link.trim();
  if (!text.startsWith(prefix)) return undefined;
  const params = new Map<string, string>();
  for (const pair of text.slice(prefix.length).split("&")) {
    const i = pair.indexOf("=");
    if (i >= 0) params.set(pair.slice(0, i), pair.slice(i + 1));
  }
  try {
    return { registry: canisterText(params.get("c") ?? ""), requestId: toRequestId(params.get("r") ?? "") };
  } catch {
    return undefined;
  }
}
