// A fake boundary node on 127.0.0.1, for tests that need no network: it answers the v4 call endpoint with a certificate
// it signs itself, and /api/v2/status with a root key of its choice. That is what a hostile node on the way to the IC
// can do, so these tests show what the client refuses. Everything the node does is written out here (the request id,
// the hash tree, the signature) instead of reusing the agent's code, so that the agent is not graded by itself; only
// the CBOR codec and the BLS curve are the libraries'. The positive control, a certificate that is accepted once its
// key is the root key, shows that what is refused is refused for its key or its content and not for its shape.
import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { Cbor } from "@icp-sdk/core/agent";
import { bls12_381 } from "@noble/curves/bls12-381.js";

const BLS = bls12_381.shortSignatures; // signatures in G1, public keys in G2, as the IC's
const DER_PREFIX = Buffer.from("308182301d060d2b0601040182dc7c0503010201060c2b0601040182dc7c05030201036100", "hex");

export interface NetworkKey {
  secretKey: Uint8Array;
  /** The key as the IC publishes its root key: 133 bytes of DER. */
  der: Uint8Array;
  derHex: string;
}

export function newNetworkKey(): NetworkKey {
  const { secretKey, publicKey } = BLS.keygen();
  const der = Buffer.concat([DER_PREFIX, publicKey.toBytes()]);
  return { secretKey, der, derHex: der.toString("hex") };
}

const sha256 = (...parts: Uint8Array[]): Buffer => createHash("sha256").update(Buffer.concat(parts)).digest();
const text = (s: string): Buffer => Buffer.from(s, "utf8");

function leb128(n: bigint): Buffer {
  const out: number[] = [];
  do {
    const byte = Number(n & 0x7fn);
    n >>= 7n;
    out.push(n > 0n ? byte | 0x80 : byte);
  } while (n > 0n);
  return Buffer.from(out);
}

// ---- The representation-independent hash of a request (the IC interface specification, "Request ids") -------------------

function hashValue(value: unknown): Buffer {
  if (typeof value === "string") return sha256(text(value));
  if (value instanceof Uint8Array) return sha256(value);
  if (typeof value === "number" || typeof value === "bigint") return sha256(leb128(BigInt(value)));
  if (Array.isArray(value)) return sha256(...value.map(hashValue));
  const pairs = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .map(([k, v]) => Buffer.concat([sha256(text(k)), hashValue(v)]));
  return sha256(...pairs.sort(Buffer.compare));
}

export const requestIdOf = (content: Record<string, unknown>): Buffer => hashValue(content);

// ---- Certificates: hash trees and their signature (the same specification, "Certification") ------------------------------

type Tree = readonly [1, Tree, Tree] | readonly [2, Uint8Array, Tree] | readonly [3, Uint8Array];
const fork = (a: Tree, b: Tree): Tree => [1, a, b];
const labeled = (label: Uint8Array | string, tree: Tree): Tree => [2, typeof label === "string" ? text(label) : label, tree];
const leaf = (value: Uint8Array | string): Tree => [3, typeof value === "string" ? text(value) : value];

function rootHash(tree: Tree): Buffer {
  switch (tree[0]) {
    case 1: return sha256(text("\x10ic-hashtree-fork"), rootHash(tree[1]), rootHash(tree[2]));
    case 2: return sha256(text("\x13ic-hashtree-labeled"), tree[1], rootHash(tree[2]));
    case 3: return sha256(text("\x10ic-hashtree-leaf"), tree[1]);
  }
}

function repliedTree(requestId: Uint8Array, reply: Uint8Array, timeNs: bigint): Tree {
  const status = fork(labeled("reply", leaf(reply)), labeled("status", leaf("replied")));
  return fork(labeled("request_status", labeled(requestId, status)), labeled("time", leaf(leb128(timeNs))));
}

/** How the node damages its certificate. */
export type Fault =
  | "none" // an honest certificate, signed with the node's key
  | "changed-after-signing" // another reply in the tree than the one that was signed
  | "other-request" // the answer to a different request id
  | "stale"; // from ten minutes ago

const sign = (key: NetworkKey, tree: Tree): Uint8Array =>
  BLS.sign(BLS.hash(Buffer.concat([text("\x0dic-state-root"), rootHash(tree)])), key.secretKey).toBytes();

const nowNs = (): bigint => BigInt(Date.now()) * 1_000_000n;

function certificate(key: NetworkKey, requestId: Buffer, reply: Uint8Array, fault: Fault): Uint8Array {
  const timeNs = fault === "stale" ? nowNs() - 10n * 60n * 1_000_000_000n : nowNs();
  const signed = repliedTree(fault === "other-request" ? sha256(requestId) : requestId, reply, timeNs);
  const shown = fault === "changed-after-signing" ? repliedTree(requestId, Uint8Array.from([...reply, 0]), timeNs) : signed;
  return Cbor.encode({ tree: shown, signature: sign(key, signed) });
}

/** The answer to a read of the network's time, which is what a client does first. */
function timeCertificate(key: NetworkKey): Uint8Array {
  const tree = labeled("time", leaf(leb128(nowNs())));
  return Cbor.encode({ tree, signature: sign(key, tree) });
}

/** Whether a read_state asks for the time and nothing else. */
function asksForTime(content: { paths?: Uint8Array[][] }): boolean {
  const paths = content.paths ?? [];
  return paths.length === 1 && paths[0].length === 1 && Buffer.from(paths[0][0]).toString() === "time";
}

// ---- The node ------------------------------------------------------------------------------------------------------------

export interface FakeNodeOptions {
  /** The key that signs the certificates of the calls. */
  signer: NetworkKey;
  /** The key that signs the answers to a read of the time (default: the signer). A hostile node can relay the network's genuine ones. */
  timeSigner?: NetworkKey;
  /** False: the node answers no read of the time at all (default true). */
  certifiedTime?: boolean;
  /** The root key that /api/v2/status claims, as a client that fetches its root key from the network would learn it. */
  advertised?: NetworkKey;
  fault?: Fault;
  /** The reply bytes (Candid) for a call, whatever the node wants the client to believe. */
  reply: (method: string, arg: Uint8Array) => Uint8Array;
}

export interface FakeNode {
  url: string;
  close(): Promise<void>;
}

async function body(request: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks);
}

export async function startFakeNode(canisterId: string, options: FakeNodeOptions): Promise<FakeNode> {
  const cbor = (response: ServerResponse, value: unknown) => response.writeHead(200, { "content-type": "application/cbor" }).end(Cbor.encode(value));
  const server: Server = createServer(async (request, response) => {
    const path = new URL(request.url ?? "/", "http://localhost").pathname;
    if (request.method === "GET" && path === "/api/v2/status") {
      cbor(response, { root_key: (options.advertised ?? options.signer).der });
    } else if (request.method === "POST" && path === `/api/v3/canister/${canisterId}/read_state`) {
      const { content } = Cbor.decode(await body(request)) as { content: { paths?: Uint8Array[][] } };
      if (asksForTime(content) && options.certifiedTime !== false) cbor(response, { certificate: timeCertificate(options.timeSigner ?? options.signer) });
      else response.writeHead(404).end(); // this node does not know the state of requests
    } else if (request.method === "POST" && path === `/api/v4/canister/${canisterId}/call`) {
      const { content } = Cbor.decode(await body(request)) as { content: Record<string, unknown> };
      const reply = options.reply(content.method_name as string, content.arg as Uint8Array);
      cbor(response, { status: "replied", certificate: certificate(options.signer, requestIdOf(content), reply, options.fault ?? "none") });
    } else {
      response.writeHead(404).end();
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }),
  };
}
