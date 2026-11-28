// Synthetic input for Rarimo's queryIdentity (release v0.1.2-query, TD3): proves the nullifier, the
// citizenship and "birth date before <today - 18 years>" for an identity registered in a one-leaf
// identity state tree. Fictional MRZ, made-up identity key. Never real passport data.
//   node make-query-input.js <rarimo-repo>/test/poseidon.js <out.json>
// Follows circuits/identityManagement/circuits/{queryIdentity,identityStateVerifier}.circom at v0.1.2-query.
"use strict";
const fs = require("fs");
const crypto = require("crypto");
const [poseidonPath, outPath] = process.argv.slice(2);
const { poseidon } = require(poseidonPath);

const p = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const mod = (x) => ((x % p) + p) % p;
function inv(a) { let [t, nt, r, nr] = [0n, 1n, p, mod(a)]; while (nr) { const q = r / nr; [t, nt] = [nt, t - q * nt]; [r, nr] = [nr, r - q * nr]; } return mod(t); }
// BabyJubjub (circomlib BabyPbk): sk * Base8 on the twisted Edwards curve a = 168700, d = 168696
const A = 168700n, D = 168696n;
const BASE8 = [5299619240641551281634865583518297030282874472190772894086521144482721001553n,
  16950150798460657717958625567821834550301663161624707787222815936182638968203n];
function add([x1, y1], [x2, y2]) {
  const t = mod(D * x1 * x2 * y1 * y2);
  return [mod((x1 * y2 + y1 * x2) * inv(1n + t)), mod((y1 * y2 - A * x1 * x2) * inv(1n - t))];
}
function mul(k, P) { let R = [0n, 1n]; let Q = P; while (k > 0n) { if (k & 1n) R = add(R, Q); Q = add(Q, Q); k >>= 1n; } return R; }

const MRZ = "P<UTOSPECIMEN<<ERIKA<<<<<<<<<<<<<<<<<<<<<<<<" + "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
const dg1 = Buffer.concat([Buffer.from("615B5F1F58", "hex"), Buffer.from(MRZ, "ascii")]);
const bits = []; for (const b of dg1) for (let i = 7; i >= 0; i--) bits.push((b >> i) & 1);
if (bits.length !== 744) throw new Error("DG1 must be 744 bits");

const skIdentity = BigInt("0x" + crypto.createHash("sha256").update("synthetic identity key").digest("hex").slice(0, 62));
const [ax, ay] = mul(skIdentity, BASE8);
const pkIdentityHash = poseidon([ax, ay]);
const pkPassportHash = BigInt("0x" + crypto.createHash("sha256").update("synthetic passport hash").digest("hex").slice(0, 62));
const chunks = [];
for (let i = 0; i < 4; i++) { let v = 0n; for (let j = 0; j < 186; j++) v += BigInt(bits[i * 186 + j]) << BigInt(j); chunks.push(v); }
const dgCommit = poseidon([...chunks, poseidon([skIdentity])]);
const identityCounter = 0n, timestamp = 1764288000n;
const key = poseidon([pkPassportHash, pkIdentityHash]);
const value = poseidon([dgCommit, identityCounter, timestamp]);
const idStateRoot = poseidon([key, value, 1n]); // one-leaf sparse Merkle tree, all siblings zero

const ascii = (s) => "0x" + Buffer.from(s, "ascii").toString("hex");
const selector = (1 << 0) | (1 << 5) | (1 << 15); // nullifier, citizenship, birth date upper bound
const input = {
  eventID: "304358862882731539112827930982999386691702727710421481944329166126417129570",
  eventData: "1217571210886365587192326979343136122389414675532",
  idStateRoot: idStateRoot.toString(),
  selector: String(selector),
  currentDate: ascii("261128"),
  timestampLowerbound: "0", timestampUpperbound: "0",
  identityCounterLowerbound: "0", identityCounterUpperbound: "0",
  birthDateLowerbound: ascii("000000"), birthDateUpperbound: ascii("081128"),
  expirationDateLowerbound: ascii("000000"), expirationDateUpperbound: ascii("000000"),
  citizenshipMask: "0",
  skIdentity: skIdentity.toString(),
  pkPassportHash: pkPassportHash.toString(),
  dg1: bits.map(String),
  idStateSiblings: new Array(80).fill("0"),
  timestamp: timestamp.toString(),
  identityCounter: identityCounter.toString(),
};
fs.writeFileSync(outPath, JSON.stringify(input));
console.log(`wrote ${outPath}`);
