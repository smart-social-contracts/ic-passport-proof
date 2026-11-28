// Builds synthetic-passport inputs for zkpassport/circuits@2e0bcec and, once the subproofs exist,
// the outer (aggregation) circuit's inputs. Synthetic test keys only, never real passport data.
//
//   tsx gen.ts inputs <rsa|ecdsa> <outdir>   -> <outdir>/<circuit>.json (ABI inputs for noir-execute)
//   tsx gen.ts outer <outdir> <proofsdir>    -> <outdir>/outer_count_4.json from <proofsdir>/<circuit>/{proof,public_inputs,vk}
//
// The passport set-up follows setupPassport() in zkpassport/circuits src/ts/tests/circuits.test.ts and
// convertPemToPackagedCertificateV1() in src/ts/test-helper.ts (Apache-2.0, Obsidion Labs / ZKPassport).
import {
  Binary,
  PassportReader,
  calculatePackagedCertificatesRoot,
  calculateCircuitRoot,
  getCircuitMerkleProof,
  getDSCCircuitInputs,
  getIDDataCircuitInputs,
  getIntegrityCheckCircuitInputs,
  getAgeCircuitInputs,
  getDiscloseCircuitInputs,
  getOuterCircuitInputs,
  getNowTimestamp,
  getServiceScopeHash,
  getServiceSubscopeHash,
  packLeBytesAndHashPoseidon2,
  getCertificateIssuerCountry,
  getSignatureAlgorithmType,
  getRSAInfo,
  getECDSAInfo,
  getKeySize,
  getAuthorityKeyId,
  getSubjectKeyId,
  getPrivateKeyUsagePeriod,
  countryCodeAlpha2ToAlpha3,
  OIDS_TO_PUBKEY_TYPE,
  OPRF_ZERO_PROOF,
} from "@zkpassport/utils"
import {
  generateSigningCertificates,
  generateSod,
  signSod,
  wrapSodInContentInfo,
} from "@zkpassport/utils/passport-generator"
import { poseidon2HashAsync } from "@zkpassport/poseidon2"
import { AsnParser, AsnSerializer } from "@peculiar/asn1-schema"
import { AlgorithmIdentifier, Certificate as X509Certificate } from "@peculiar/asn1-x509"
import { id_sha256WithRSAEncryption } from "@peculiar/asn1-rsa"
import { id_ecdsaWithSHA256 } from "@peculiar/asn1-ecc"
import fs from "fs"
import path from "path"

const SALTS = { dg1Salt: 3n, expiryDateSalt: 3n, dg2HashSalt: 3n, privateNullifierSalt: 3n }
// Synthetic MRZ from the upstream tests (fictional holder)
const MRZ = "P<AUSSILVERHAND<<JOHNNY<<<<<<<<<<<<<<<<<<<<<PA1234567_AUS881112_M300101_<CYBERCITY<<<<<<"

const PROFILES = {
  rsa: {
    certParams: {
      cscSigningHashAlgorithm: "SHA-256", cscKeyType: "RSA", cscKeySize: 4096,
      dscSigningHashAlgorithm: "SHA-256", dscKeyType: "RSA", dscKeySize: 2048,
    },
    sodAlgorithm: new AlgorithmIdentifier({ algorithm: id_sha256WithRSAEncryption }),
    circuits: {
      dsc: "sig_check_dsc_tbs_700_rsa_pkcs_4096_sha256",
      id: "sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256",
      integrity: "data_check_integrity_sa_sha256_dg_sha256",
    },
  },
  ecdsa: {
    certParams: {
      cscSigningHashAlgorithm: "SHA-256", cscKeyType: "ECDSA", cscCurve: "P-256",
      dscSigningHashAlgorithm: "SHA-256", dscKeyType: "ECDSA", dscCurve: "P-256",
    },
    sodAlgorithm: new AlgorithmIdentifier({ algorithm: id_ecdsaWithSHA256 }),
    circuits: {
      dsc: "sig_check_dsc_tbs_700_ecdsa_nist_p256_sha256",
      id: "sig_check_id_data_tbs_700_ecdsa_nist_p256_sha256",
      integrity: "data_check_integrity_sa_sha256_dg_sha256",
    },
  },
} as const

function toJsonable(v: any): any {
  if (typeof v === "bigint") return "0x" + v.toString(16)
  if (Array.isArray(v)) return v.map(toJsonable)
  if (v instanceof Uint8Array) return Array.from(v)
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toJsonable(x)]))
  return v
}

function writeInputs(outdir: string, name: string, inputs: any) {
  // Fill parameters the helper leaves out but the ABI wants (the non-salted OPRF proof)
  const abi = JSON.parse(fs.readFileSync(path.join(process.env.ZKP_TARGET!, `${name}.json`), "utf8")).abi
  const full: any = { ...inputs }
  for (const p of abi.parameters) {
    if (!(p.name in full)) {
      if (p.name === "oprf_proof") full.oprf_proof = OPRF_ZERO_PROOF
      else throw new Error(`${name}: helper did not produce input ${p.name}`)
    }
  }
  for (const k of Object.keys(full)) {
    if (!abi.parameters.some((p: any) => p.name === k)) delete full[k]
  }
  fs.writeFileSync(path.join(outdir, `${name}.json`), JSON.stringify(toJsonable(full)))
  console.log(`wrote ${name}.json`)
}

function pemToDer(pem: string): Uint8Array {
  const b64 = pem.replace(/-----(BEGIN|END) CERTIFICATE-----/g, "").replace(/\s+/g, "")
  return new Uint8Array(Buffer.from(b64, "base64"))
}

async function packCert(pem: string): Promise<any> {
  const der = pemToDer(pem)
  const x509 = AsnParser.parse(der, X509Certificate)
  const fingerprint = `0x${(await packLeBytesAndHashPoseidon2(der)).toString(16).padStart(64, "0")}`
  const validity = x509.tbsCertificate.validity
  const country = countryCodeAlpha2ToAlpha3(getCertificateIssuerCountry(x509))
  const oid = x509.tbsCertificate.subjectPublicKeyInfo.algorithm.algorithm
  const pkType = (OIDS_TO_PUBKEY_TYPE as any)[oid] ?? oid
  const common = {
    country,
    signature_algorithm: getSignatureAlgorithmType(x509),
    validity: {
      not_before: Math.floor(validity.notBefore.getTime().getTime() / 1000),
      not_after: Math.floor(validity.notAfter.getTime().getTime() / 1000),
    },
    authority_key_identifier: getAuthorityKeyId(x509),
    subject_key_identifier: getSubjectKeyId(x509),
    private_key_usage_period: getPrivateKeyUsagePeriod(x509),
    fingerprint,
  }
  if (pkType === "rsaEncryption" || pkType === "rsassa-pss") {
    const rsa = getRSAInfo(x509.tbsCertificate.subjectPublicKeyInfo)
    return { ...common, public_key: { type: "RSA", modulus: `0x${rsa.modulus.toString(16)}`, exponent: Number(rsa.exponent), key_size: getKeySize(x509.tbsCertificate.subjectPublicKeyInfo) } }
  }
  const ec = getECDSAInfo(x509.tbsCertificate.subjectPublicKeyInfo)
  const half = ec.publicKey.length / 2
  return {
    ...common,
    public_key: {
      type: "EC", curve: ec.curve, key_size: ec.keySize,
      public_key_x: `0x${Buffer.from(ec.publicKey.slice(1, half + 1)).toString("hex")}`,
      public_key_y: `0x${Buffer.from(ec.publicKey.slice(half + 1)).toString("hex")}`,
    },
  }
}

async function inputs(profileName: keyof typeof PROFILES, outdir: string) {
  const profile = PROFILES[profileName]
  fs.mkdirSync(outdir, { recursive: true })
  const dg1 = Binary.fromHex("615B5F1F58").concat(Binary.from(MRZ))
  const { cscPem, dsc, dscKeys } = await generateSigningCertificates(profile.certParams as any)
  const { sod } = await generateSod(dg1, [dsc], "SHA-256", profile.sodAlgorithm)
  const { sod: signedSod } = await signSod(sod, dscKeys, "SHA-256")
  const packagedCerts: any = { version: 1, timestamp: Math.floor(Date.UTC(2026, 0, 1) / 1000), root: "", certificates: [await packCert(cscPem)], masterlists: [], revocations: [] }
  packagedCerts.root = await calculatePackagedCertificatesRoot(packagedCerts)
  const reader = new PassportReader()
  reader.loadPassport(dg1, Binary.from(AsnSerializer.serialize(wrapSodInContentInfo(signedSod))))
  const passport: any = reader.getPassportViewModel()
  const now = getNowTimestamp()
  const scope = getServiceScopeHash("example.test")
  const subscope = getServiceSubscopeHash("bench")

  writeInputs(outdir, profile.circuits.dsc, await getDSCCircuitInputs(passport, 1n, packagedCerts))
  writeInputs(outdir, profile.circuits.id, await getIDDataCircuitInputs(passport, 1n, 2n))
  writeInputs(outdir, profile.circuits.integrity, await getIntegrityCheckCircuitInputs(passport, 2n, SALTS))
  writeInputs(outdir, "compare_age", await getAgeCircuitInputs(passport, { age: { gte: 18 } } as any, SALTS, 0n, scope, subscope, now))
  writeInputs(outdir, "disclose_bytes", await getDiscloseCircuitInputs(passport, { nationality: { disclose: true } } as any, SALTS, 0n, scope, subscope, now))
  fs.writeFileSync(path.join(outdir, "profile.json"), JSON.stringify({ profile: profileName, ...profile.circuits, now }))
}

function readFields(file: string): string[] {
  const hex = fs.readFileSync(file).toString("hex")
  return (hex.match(/.{1,64}/g) ?? []).map((x) => `0x${x}`)
}

async function outer(outdir: string, proofsdir: string) {
  const prof = JSON.parse(fs.readFileSync(path.join(outdir, "profile.json"), "utf8"))
  const names = [prof.dsc, prof.id, prof.integrity, "compare_age"]
  const subs = await Promise.all(names.map(async (n) => {
    const dir = path.join(proofsdir, n)
    const vkey = readFields(path.join(dir, "vk"))
    const vkeyHash = `0x${(await poseidon2HashAsync(vkey.map((x) => BigInt(x)))).toString(16)}`
    return { name: n, proof: readFields(path.join(dir, "proof")), publicInputs: readFields(path.join(dir, "public_inputs")), vkey, vkeyHash }
  }))
  // A circuit registry made of just these four vkey hashes (the upstream one is built from the release)
  const manifest: any = { version: "bench", root: "", circuits: Object.fromEntries(subs.map((s) => [s.name, { hash: s.vkeyHash }])) }
  manifest.root = await calculateCircuitRoot({ hashes: subs.map((s) => s.vkeyHash) })
  const ocp = await Promise.all(subs.map(async (s) => {
    const mp = await getCircuitMerkleProof(s.vkeyHash, manifest)
    return { proof: s.proof, publicInputs: s.publicInputs, vkey: s.vkey, keyHash: s.vkeyHash, treeHashPath: mp.path, treeIndex: mp.index.toString() }
  }))
  const ins: any = getOuterCircuitInputs(ocp[0], ocp[1], ocp[2], [ocp[3]], manifest.root)
  writeInputs(outdir, "outer_count_4", { ...ins, oprf_pk_hash: "0x0", verification_method: subs[2].publicInputs[2] })
}

async function main() {
  const [cmd, a, b] = process.argv.slice(2)
  if (cmd === "inputs") await inputs(a as any, b)
  else if (cmd === "outer") await outer(a, b)
  else throw new Error("usage: gen.ts inputs <rsa|ecdsa> <outdir> | outer <outdir> <proofsdir>")
}
main().catch((e) => { console.error(e); process.exit(1) })
