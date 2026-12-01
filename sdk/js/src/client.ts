import { HttpAgent, type Identity } from "@icp-sdk/core/agent";
import { IDL } from "@icp-sdk/core/candid";
import { Principal } from "@icp-sdk/core/principal";
import { fromHex } from "./bytes.js";
import {
  CreateRequestResultIdl,
  RequestInfoIdl,
  RequestResultIdl,
  RequestSpecIdl,
  StatusIdl,
  toRegistryStatus,
  toRequestInfo,
  toRequestResult,
  type RawRequestInfo,
  type RawRequestResult,
  type RawStatus,
} from "./candid.js";
import type { ExpectedRequest } from "./check.js";
import { buildDeepLink, canisterText } from "./link.js";
import { checkScope, MAX_EXPIRY_SECONDS, queryToMask } from "./query.js";
import type { Query, RegistryStatus, RequestInfo, RequestResult } from "./types.js";

/** The IC mainnet's API boundary nodes. Its root key is built into the agent. */
export const MAINNET_HOST = "https://icp-api.io";

/**
 * This project's registry canister on the IC mainnet (since 1 Dec 2026, docs/STATUS.md): the one the app's release
 * builds answer. It takes requests only from the requesters its controller has listed, so give your
 * `client.requester` to its operator first. A project that runs its own registry (docs/OWN_DEPLOYMENT.md) passes that
 * one's id instead. The identifiers of your users' passports are derived from the registry's id: pick one and keep it.
 */
export const MAINNET_REGISTRY = "p7rgz-myaaa-aaaac-qhraa-cai";

const DEFAULT_EXPIRY_SECONDS = 15 * 60;
const TERMINAL: readonly string[] = ["Verified", "Superseded", "Expired", "Failed"];

/** The registry answered `Err(text)`: it refused the call, and says why. */
export class RegistryRefused extends Error {
  override name = "RegistryRefused";
}

export interface ClientOptions {
  /** The registry canister id, as text: `MAINNET_REGISTRY`, or your own registry's. */
  registry: string;
  /**
   * The requester's identity, for example an `Ed25519KeyIdentity`. Its principal becomes the requester of every
   * request, and only it can read the results. It cannot be the anonymous identity.
   */
  identity: Identity;
  /** Where to send the calls. Default: the IC mainnet. A local replica is usually `http://localhost:4943`. */
  host?: string;
  /**
   * The network's root key (bytes, or hex of its DER form) for anything but the IC mainnet. Take it from your own
   * records, never from the network being checked.
   */
  rootKey?: Uint8Array | string;
}

export interface NewRequest extends Query {
  /** Your label for what the proof is for, 1 to 256 bytes. The holder sees it, and identifiers are per scope. */
  scope: string;
  /** How long the request stays open. Default 900 (15 minutes), at most 86400 (24 hours). */
  expiresInSeconds?: number;
  /**
   * Where the app offers to send the holder back after an answer: an `https://` link of at most 512 bytes, printable
   * ASCII, with a host name, without a user name, a fragment (`#...`) or a backslash. The registry refuses any other
   * with a reason. The app shows the host and opens the link only after a verified answer: it is not part of what the
   * proof binds, so never treat arriving on it as proof of anything.
   */
  returnUrl?: string;
}

/** A request the registry created: what to show the holder, and what to check in the answer. */
export interface IssuedRequest {
  registry: string;
  requestId: bigint;
  scope: string;
  query: Query;
  expiresAtNs: bigint;
  /** `ipp://request?c=<registry>&r=<request id>`: show it as a QR code (`qrSvg`) or a link. */
  link: string;
}

export interface WaitOptions {
  /** How long to wait for an answer, in milliseconds. Default 5 minutes; 0 asks once. */
  timeoutMs?: number;
  /** The pause between two questions, in milliseconds. Default 3000. */
  pollMs?: number;
  signal?: AbortSignal;
}

/**
 * The registry's requester calls. Every call is a signed, replicated call whose certificate is checked against the
 * root key: the answers to `result` and `request_info` are declared as queries, but a query's answer is signed by one
 * node only, and a requester acts on what it says.
 */
export class RegistryClient {
  readonly registry: string;
  private readonly canister: Principal;
  private readonly agent: HttpAgent;
  private readonly identity: Identity;
  private timeSynced?: Promise<void>;

  constructor(options: ClientOptions) {
    this.registry = canisterText(options.registry);
    this.canister = Principal.fromText(this.registry);
    this.identity = options.identity;
    if (options.identity.getPrincipal().isAnonymous()) throw new Error("a requester needs an identity of its own, not the anonymous one");
    const rootKey = typeof options.rootKey === "string" ? fromHex(options.rootKey) : options.rootKey;
    this.agent = HttpAgent.createSync({ host: options.host ?? MAINNET_HOST, identity: options.identity, rootKey });
  }

  /** The requester principal, as text: the one to give to the registry's operator. */
  get requester(): string {
    return this.identity.getPrincipal().toText();
  }

  /** The registry's version and environment ("test" on a registry in test mode). */
  async status(): Promise<RegistryStatus> {
    return toRegistryStatus((await this.call("status", [], [], StatusIdl)) as RawStatus);
  }

  /** Creates a request; the caller becomes its requester. Throws `RegistryRefused` if the registry says no. */
  async createRequest(input: NewRequest): Promise<IssuedRequest> {
    const { scope, expiresInSeconds = DEFAULT_EXPIRY_SECONDS, returnUrl, ...query } = input;
    checkScope(scope);
    if (!(expiresInSeconds > 0 && expiresInSeconds <= MAX_EXPIRY_SECONDS)) {
      throw new RangeError(`expiresInSeconds must be more than 0 and at most ${MAX_EXPIRY_SECONDS}`);
    }
    const { mask, minAge } = queryToMask(query);
    await this.syncTime();
    const networkNowMs = Date.now() + this.agent.getTimeDiffMsecs(); // the registry judges the expiry by the network's clock
    const expiresAtNs = BigInt(networkNowMs) * 1_000_000n + BigInt(Math.round(expiresInSeconds * 1000)) * 1_000_000n;
    const spec = { scope, mask, min_age: minAge, expires_at_ns: expiresAtNs, return_url: returnUrl === undefined ? [] : [returnUrl] };
    const answer = (await this.call("create_request", [RequestSpecIdl], [spec], CreateRequestResultIdl)) as { Ok?: bigint; Err?: string };
    if (answer.Err !== undefined || answer.Ok === undefined) throw new RegistryRefused(answer.Err ?? "no request id");
    return { registry: this.registry, requestId: answer.Ok, scope, query, expiresAtNs, link: buildDeepLink(this.registry, answer.Ok) };
  }

  /** What the phone sees of the request. Undefined if there is no such request (or it was deleted). */
  async requestInfo(requestId: bigint): Promise<RequestInfo | undefined> {
    const answer = (await this.call("request_info", [IDL.Nat64], [requestId], IDL.Opt(RequestInfoIdl))) as [] | [RawRequestInfo];
    return answer.length ? toRequestInfo(answer[0]) : undefined;
  }

  /**
   * What the registry holds about your request, in the form `checkResult` expects, to rebuild the expectations (its
   * registry, scope and query) from the certified `request_info` instead of from your own copy of them. It does not
   * say whose request it is: it proves only that the request is this requester's, not this user's. So keep a record of
   * which user each request was made for, and pass this only a request id from that record, never one the browser
   * sends. Undefined if there is no such request or it was made by another requester.
   */
  async expectedRequest(requestId: bigint): Promise<ExpectedRequest | undefined> {
    const info = await this.requestInfo(requestId);
    if (info === undefined || info.requestId !== requestId || info.requester !== this.requester || info.registry !== this.registry) return undefined;
    return { registry: info.registry, requestId, scope: info.scope, query: info.query };
  }

  /**
   * The request's status and, once verified, the facts the proof showed. Only the requester may read it: for any
   * other caller, or after the registry deleted it (30 days after the request expired), the answer is undefined.
   */
  async result(requestId: bigint): Promise<RequestResult | undefined> {
    const answer = (await this.call("result", [IDL.Nat64], [requestId], IDL.Opt(RequestResultIdl))) as [] | [RawRequestResult];
    return answer.length ? toRequestResult(answer[0]) : undefined;
  }

  /**
   * Asks for the result until the request is answered, expired or failed, or until the timeout. Returns the last
   * answer, which is not final if it timed out (its status is Open or Verifying).
   */
  async waitForResult(requestId: bigint, options: WaitOptions = {}): Promise<RequestResult | undefined> {
    const { timeoutMs = 5 * 60_000, pollMs = 3000, signal } = options;
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      signal?.throwIfAborted();
      const answer = await this.result(requestId);
      const remaining = deadline - Date.now();
      if (answer === undefined || TERMINAL.includes(answer.status) || remaining <= 0) return answer;
      await sleep(Math.min(pollMs, remaining), signal);
    }
  }

  /**
   * Learns the network's time from a certified read, once. The agent refuses certificates that are more than 5 minutes
   * old by that time. If it has not learnt it when it meets one that looks old, it tries to learn it then, and when that
   * gets it nothing (a node that serves old certificates and fails the reads) it tries again for ever. So learn it
   * first, and fail with a plain error when it cannot be learnt.
   */
  private syncTime(): Promise<void> {
    this.timeSynced ??= (async () => {
      await this.agent.syncTime({ canisterId: this.canister });
      if (!this.agent.hasSyncedTime()) throw new Error("the network gave no certified time: is the host a node of the network?");
    })().catch((error: unknown) => {
      this.timeSynced = undefined;
      throw error;
    });
    return this.timeSynced;
  }

  private async call(method: string, argTypes: IDL.Type[], args: unknown[], resultType: IDL.Type): Promise<unknown> {
    await this.syncTime();
    const { reply } = await this.agent.update(this.canister, { methodName: method, arg: IDL.encode(argTypes, args) });
    if (reply === undefined) throw new Error(`the registry's ${method} sent no reply`);
    return IDL.decode([resultType], reply)[0];
  }
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}
