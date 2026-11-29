import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";
import { fromHex, toHex } from "./bytes.js";

// PKCS#8 wrappers of an Ed25519 seed: version 1 (what `openssl genpkey -algorithm ed25519` writes) and version 2
// (what dfx writes; the public key follows the seed). Both are 16 header bytes, then the 32-byte seed.
const PKCS8_HEADERS = ["302e020100300506032b657004220420", "3053020101300506032b657004220420"];
const SEED_START = 16;
const SEED_END = 48;

/** A new random identity. Keep it (see `identityToPem`): the requester principal, and so every request, depends on it. */
export function generateIdentity(): Ed25519KeyIdentity {
  return Ed25519KeyIdentity.generate();
}

/** Reads an Ed25519 private key in PEM form: `openssl genpkey -algorithm ed25519`, or `dfx identity export`. */
export function identityFromPem(pem: string): Ed25519KeyIdentity {
  const base64 = pem.replace(/-----(BEGIN|END) PRIVATE KEY-----/g, "").replace(/\s+/g, "");
  let der: Uint8Array;
  try {
    der = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  } catch {
    throw new Error("not a PEM private key");
  }
  if (der.length < SEED_END || !PKCS8_HEADERS.includes(toHex(der.subarray(0, SEED_START)))) {
    throw new Error("not an Ed25519 private key in PKCS#8 form");
  }
  return Ed25519KeyIdentity.fromSecretKey(der.slice(SEED_START, SEED_END));
}

/** The identity's private key as a PEM (PKCS#8 version 1) that `identityFromPem` and OpenSSL read. Store it like a secret. */
export function identityToPem(identity: Ed25519KeyIdentity): string {
  const seed = identity.getKeyPair().secretKey.slice(0, SEED_END - SEED_START);
  const der = Uint8Array.from([...fromHex(PKCS8_HEADERS[0]), ...seed]);
  const base64 = btoa(String.fromCharCode(...der));
  return `-----BEGIN PRIVATE KEY-----\n${base64}\n-----END PRIVATE KEY-----\n`;
}
