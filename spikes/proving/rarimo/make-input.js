// Synthetic input for Rarimo's registerIdentity_1_256_3_5_576_248_NA (RSA-2048 PKCS#1 v1.5 + SHA-256 DSC
// signing the SOD, SHA-256 data-group hashes, TD3, encapsulated content of 5 SHA-256 blocks, EC hash at
// bit 576 of the signed attributes, DG1 hash at bit 248 of the EC, no DG15/AA).
// Fresh synthetic RSA key, fictional MRZ. Never real passport data.
//   node make-input.js <rarimo-repo>/test/poseidon.js <leaf: sha2|poseidon5> <out.json>
// Bit layout, limb split and padding follow test/process_passport.js in rarimo/passport-zk-circuits (MIT).
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const [poseidonPath, leafMode, outPath] = process.argv.slice(2);
const { poseidon } = require(poseidonPath);

const sha256 = (b) => crypto.createHash("sha256").update(b).digest();
const hex = (s) => Buffer.from(s.replace(/\s+/g, ""), "hex");
function der(tag, body) {
  const n = body.length;
  const len = n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
}

// DG1: tag 61, length 5B, then 5F1F 58 + 88 MRZ characters (TD3) = 93 bytes
const MRZ = "P<UTOSPECIMEN<<ERIKA<<<<<<<<<<<<<<<<<<<<<<<<" + "L898902C36UTO7408122F1204159ZE184226B<<<<<10";
const dg1 = Buffer.concat([hex("615B5F1F58"), Buffer.from(MRZ, "ascii")]);
if (dg1.length !== 93) throw new Error("DG1 must be 93 bytes");

// LDSSecurityObject with six SHA-256 data-group hashes (DG1 first)
const sha256AlgId = hex("300D060960864801650304020105 00");
const dgEntry = (n, h) => der(0x30, Buffer.concat([hex("0201"), Buffer.from([n]), der(0x04, h)]));
const dgHashes = [dgEntry(1, sha256(dg1))];
for (const n of [2, 3, 7, 11, 12]) dgHashes.push(dgEntry(n, sha256(Buffer.from(`synthetic DG${n}`))));
const ec = der(0x30, Buffer.concat([hex("020100"), sha256AlgId, der(0x30, Buffer.concat(dgHashes))]));
const dg1At = ec.indexOf(sha256(dg1));
const ecBlocks = Math.ceil((ec.length + 9) / 64);
if (dg1At * 8 !== 248 || ecBlocks !== 5) throw new Error(`EC layout: dg1 at bit ${dg1At * 8}, ${ecBlocks} blocks`);

// Signed attributes: contentType (ldsSecurityObject), signingTime, messageDigest = SHA-256(EC)
const attr = (oid, val) => der(0x30, Buffer.concat([der(0x06, hex(oid)), der(0x31, val)]));
const sa = der(0x31, Buffer.concat([
  attr("2A864886F70D010903", der(0x06, hex("678108010101"))),
  attr("2A864886F70D010905", der(0x17, Buffer.from("261128000000Z", "ascii"))),
  attr("2A864886F70D010904", der(0x04, sha256(ec))),
]));
const ecAt = sa.indexOf(sha256(ec));
if (ecAt * 8 !== 576 || Math.ceil((sa.length + 9) / 64) !== 2) throw new Error(`SA layout: ec hash at bit ${ecAt * 8}`);

// Synthetic DSC key, RSA-2048, e = 65537; RSASSA-PKCS1-v1_5 with SHA-256 over the DER signed attributes
const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
const sig = crypto.sign("sha256", sa, privateKey);
if (!crypto.verify("sha256", sa, publicKey, sig)) throw new Error("signature does not verify");
const n = BigInt("0x" + Buffer.from(publicKey.export({ format: "jwk" }).n, "base64url").toString("hex"));
const s = BigInt("0x" + sig.toString("hex"));

function shaPadBits(buf, blocks) {
  const total = blocks * 64;
  const out = Buffer.alloc(total);
  buf.copy(out);
  out[buf.length] = 0x80;
  out.writeBigUInt64BE(BigInt(buf.length) * 8n, total - 8);
  if (buf.length + 9 > total) throw new Error("does not fit");
  const bits = [];
  for (const byte of out) for (let i = 7; i >= 0; i--) bits.push(String((byte >> i) & 1));
  return bits;
}
const limbs = (x) => { const r = []; for (let i = 0; i < 32; i++) { r.push((x & ((1n << 64n) - 1n)).toString()); x >>= 64n; } return r; };

let leaf;
if (leafMode === "sha2") {
  leaf = BigInt("0x" + sha256(hex(n.toString(16).padStart(512, "0"))).toString("hex")) >> 8n;
} else {
  // pre-Sep-2026 leaf: Poseidon5 over 5 values packed from limbs [3i, 3i+1, 3i+2]
  const p = limbs(n).map(BigInt);
  const t = []; for (let i = 0; i < 5; i++) t.push(p[3 * i] * 2n ** 128n + p[3 * i + 1] * 2n ** 64n + p[3 * i + 2]);
  leaf = poseidon(t);
}
const root = poseidon([leaf, leaf, 1n]);

const input = {
  encapsulatedContent: shaPadBits(ec, 5),
  dg1: shaPadBits(dg1, 2),
  dg15: [],
  signedAttributes: shaPadBits(sa, 2),
  signature: limbs(s),
  pubkey: limbs(n),
  slaveMerkleRoot: root.toString(),
  slaveMerkleInclusionBranches: new Array(80).fill("0"),
  skIdentity: "0x" + sha256(ec).toString("hex").slice(0, 62),
};
fs.writeFileSync(outPath, JSON.stringify(input));
console.log(`wrote ${outPath}: ec ${ec.length} B, sa ${sa.length} B, leaf ${leafMode}`);
