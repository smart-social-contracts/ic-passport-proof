// The phone's side of the protocol with a made-up passport: what the app does when its holder approves a request
// (docs/design/protocol.md), so that a demo needs no phone. The documents are the synthetic ones of
// tools/synthetic-passport, whose registration proofs are committed in circuits/fixtures. The request proof is made
// now, because it binds this request's nonce: circuits/scripts/prove-request, which needs nargo and bb on PATH.
// Like the app, it calls the registry as the anonymous principal.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { HttpAgent } from "@icp-sdk/core/agent";
import { IDL } from "@icp-sdk/core/candid";
import { Principal } from "@icp-sdk/core/principal";

const FIXTURES = new URL("../../circuits/fixtures/", import.meta.url);
const PROVER = new URL("../../circuits/scripts/prove-request", import.meta.url).pathname;
// The documents that have registration proofs in circuits/fixtures, and so can be registered.
export const PROFILES = ["ecdsa_noaa", "rsa_aa"];

// The parts of registry.did the phone uses. A record may list fewer fields than the registry sends: the rest is skipped.
const blob = IDL.Vec(IDL.Nat8);
const Proof = IDL.Record({ circuit_id: IDL.Text, proof: blob, public_inputs: blob });
const RequestInfo = IDL.Record({
  requester: IDL.Principal,
  scope: IDL.Text,
  scope_id: blob,
  mask: IDL.Nat8,
  min_age: IDL.Nat8,
  expires_at_ns: IDL.Nat64,
  nonce: blob,
  binding: blob,
  aa_challenge: blob,
});
const TreeInfo = IDL.Record({ root: blob });
const Registered = IDL.Variant({ Ok: IDL.Reserved, Err: IDL.Text });
const Submitted = IDL.Variant({ Ok: IDL.Record({ chip_auth: IDL.Variant({ none_unsupported: IDL.Null, aa_fresh: IDL.Null, aa_skipped: IDL.Null }) }), Err: IDL.Text });

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const fixture = (name) => new Uint8Array(readFileSync(new URL(name, FIXTURES)));
const seconds = (since) => Math.round((performance.now() - since) / 100) / 10;

/** The registry refused the phone's answer, or there was nothing to answer. `message` says why. */
export class AnswerRefused extends Error {
  name = "AnswerRefused";
}

export class Phone {
  #agent;
  #registry;
  #used = new Set(); // documents that have answered in this registry's current scope: it counts each once
  #busy = false;
  #synced;

  /** `host` and `rootKey` (hex, from the local IC's records) as for the SDK's RegistryClient. */
  constructor({ registry, host, rootKey }) {
    this.#registry = Principal.fromText(registry);
    this.#agent = HttpAgent.createSync({ host, rootKey: Buffer.from(rootKey, "hex") });
  }

  /**
   * Answers the open request `requestId` and returns once the registry has accepted the proof. Without `profile` it
   * takes the first made-up passport that has not answered yet. Throws AnswerRefused with the registry's reason.
   */
  async answer(requestId, profile) {
    if (this.#busy) throw new AnswerRefused("an answer is already being made: wait for it");
    this.#busy = true;
    try {
      const candidates = profile ? [profile] : PROFILES.filter((name) => !this.#used.has(name));
      if (candidates.length === 0) {
        throw new AnswerRefused("every made-up passport has answered in this scope already (a passport counts once): restart the demo, or start it with another DEMO_SCOPE");
      }
      for (const name of candidates) {
        try {
          return await this.#answerWith(requestId, name);
        } catch (error) {
          if (!/nullifier used/.test(error.message)) throw error;
          this.#used.add(name); // another passport may still be free
          if (name === candidates.at(-1)) throw new AnswerRefused(`${error.message}: pass another profile, or restart the demo`);
        }
      }
    } finally {
      this.#busy = false;
    }
  }

  async #answerWith(requestId, profile) {
    if (!PROFILES.includes(profile)) throw new AnswerRefused(`unknown profile ${profile}: one of ${PROFILES.join(", ")}`);
    const timings = {};
    const [info] = await this.#call("request_info", [IDL.Nat64], [requestId], IDL.Opt(RequestInfo));
    if (info === undefined) throw new AnswerRefused(`the registry has no request ${requestId}`);

    let started = performance.now();
    const registered = await this.#register(profile, requestId);
    timings.registerSeconds = seconds(started);

    started = performance.now();
    const proof = await this.#prove(profile, requestId, info);
    timings.proveSeconds = seconds(started);

    started = performance.now();
    const submitted = await this.#call("submit_proof", [IDL.Nat64, Proof], [requestId, proof], Submitted);
    timings.submitSeconds = seconds(started);
    if ("Err" in submitted) throw new AnswerRefused(submitted.Err);
    this.#used.add(profile);
    return { profile, circuit: proof.circuit_id, chipAuth: Object.keys(submitted.Ok.chip_auth)[0], registered, ...timings };
  }

  /** Adds the document to the registry's tree, with the committed registration proofs, unless it is there. */
  async #register(profile, requestId) {
    const manifest = JSON.parse(readFileSync(new URL(`${profile}.json`, FIXTURES), "utf8"));
    const leaves = (await this.#leaves()).map(hex);
    if (leaves.includes(manifest.leaf)) return false;
    const proofs = manifest.registration.map((p) => ({ circuit_id: p.circuit_id, proof: fixture(p.proof), public_inputs: fixture(p.public_inputs) }));
    const answered = await this.#call("register_document", [IDL.Nat64, IDL.Vec(Proof)], [requestId, proofs], Registered);
    if ("Err" in answered && !/already in the document tree/.test(answered.Err)) throw new AnswerRefused(`register_document: ${answered.Err}`);
    return true;
  }

  async #leaves() {
    return this.#call("leaves", [IDL.Nat64, IDL.Nat32], [0n, 8192], IDL.Vec(blob));
  }

  async #prove(profile, requestId, info) {
    const tree = await this.#call("document_tree", [], [], TreeInfo);
    const input = requestJson(
      {
        registry: hex(this.#registry.toUint8Array()),
        requester: hex(info.requester.toUint8Array()),
        scope: info.scope,
        mask: info.mask,
        min_age: info.min_age,
        nonce: hex(info.nonce),
        scope_id: hex(info.scope_id),
        binding: hex(info.binding),
        aa_challenge: hex(info.aa_challenge),
        tree_root: hex(tree.root),
        leaves: (await this.#leaves()).map(hex),
      },
      {
        request_id: requestId,
        expires_at_ns: info.expires_at_ns,
        now_ns: BigInt(Date.now() + this.#agent.getTimeDiffMsecs()) * 1_000_000n, // the registry's clock decides the date
      },
    );
    // The request is not about the chip, so a document that has Active Authentication answers without it.
    const withoutChip = profile.includes("aa") && !profile.includes("noaa");
    const answer = JSON.parse(await run(PROVER, [profile, ...(withoutChip ? ["noaa"] : [])], input));
    return { circuit_id: answer.circuit_id, proof: Buffer.from(answer.proof, "hex"), public_inputs: Buffer.from(answer.public_inputs, "hex") };
  }

  /** A replicated call as the anonymous principal, like the SDK's: a query's answer from one node is not trusted. */
  async #call(method, argTypes, args, resultType) {
    await this.#syncTime();
    const { reply } = await this.#agent.update(this.#registry, { methodName: method, arg: IDL.encode(argTypes, args) });
    if (reply === undefined) throw new Error(`the registry's ${method} sent no reply`);
    return IDL.decode([resultType], reply)[0];
  }

  #syncTime() {
    this.#synced ??= this.#agent.syncTime({ canisterId: this.#registry });
    return this.#synced;
  }
}

/**
 * The request as prove-request reads it. The request id and the times in nanoseconds are 63 bits, which as JavaScript
 * numbers would lose digits, so they are written into the JSON text as the bigints they are.
 */
function requestJson(fields, bigints) {
  const numbers = Object.entries(bigints).map(([name, value]) => `"${name}":${value}`);
  return `${JSON.stringify(fields).slice(0, -1)},${numbers.join(",")}}`;
}

/** Runs a program with `input` on its stdin and returns its stdout; its stderr is the error, if it fails. */
function run(program, args, input) {
  return new Promise((resolve, reject) => {
    const child = spawn(program, args, { stdio: ["pipe", "pipe", "pipe"] });
    const out = [];
    const err = [];
    child.stdout.on("data", (chunk) => out.push(chunk));
    child.stderr.on("data", (chunk) => err.push(chunk));
    child.on("error", reject);
    child.on("close", (code) => {
      if (code === 0) return resolve(Buffer.concat(out).toString());
      reject(new AnswerRefused(`${PROVER.split("/").pop()} ${args.join(" ")} failed: ${Buffer.concat(err).toString().trim().slice(-600)}`));
    });
    child.stdin.end(input);
  });
}
