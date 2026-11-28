//! Phase-0 spike harness: generate synthetic Groth16 proofs, load UltraHonk fixtures, deploy the verifier canisters
//! to a local PocketIC and record instructions (from the canister) and cycles (balance before/after each call).
//!   bench <verifier_rs.wasm> <honk-fixture-dir>... [--py <basilisk.wasm>]
//! Each honk fixture dir holds `proof`, `vk`, `pubs` and a file `zk` or `plain`.
use std::{fs, path::PathBuf};

use ark_bn254::{Bn254, Fr};
use ark_groth16::Groth16;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, SynthesisError};
use ark_serialize::{CanonicalSerialize, Compress};
use ark_snark::SNARK;
use ark_std::{rand::{rngs::StdRng, SeedableRng}, UniformRand};
use candid::{decode_one, encode_args, CandidType, Deserialize, Principal};
use pocket_ic::{PocketIc, PocketIcBuilder};
use serde_json::json;

#[derive(CandidType, Deserialize, Debug)]
struct BenchResult {
    ok: bool,
    instructions: u64,
    error: Option<String>,
    detail: Option<String>,
}

/// n public inputs x_i, each the square of a private w_i: the verifier's work grows with n (one G1 scalar mul each).
#[derive(Clone)]
struct Squares(Vec<Fr>);
impl ConstraintSynthesizer<Fr> for Squares {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        for w in self.0 {
            let wv = cs.new_witness_variable(|| Ok(w))?;
            let xv = cs.new_input_variable(|| Ok(w * w))?;
            cs.enforce_constraint(LinearCombination::from(wv), LinearCombination::from(wv), LinearCombination::from(xv))?;
        }
        Ok(())
    }
}

fn ser<T: CanonicalSerialize>(t: &T, c: Compress) -> Vec<u8> {
    let mut v = Vec::new();
    t.serialize_with_mode(&mut v, c).unwrap();
    v
}

struct Env {
    pic: PocketIc,
}

impl Env {
    fn install(&self, wasm: &[u8]) -> Principal {
        let id = self.pic.create_canister();
        self.pic.add_cycles(id, 100_000_000_000_000);
        self.pic.install_canister(id, wasm.to_vec(), encode_args(()).unwrap(), None);
        id
    }
    /// Returns (result, cycles burned by the call as seen in the canister's balance).
    fn call(&self, id: Principal, method: &str, arg: Vec<u8>) -> (BenchResult, u128) {
        // let pending cycle accounting (refunds of prepaid execution) settle before each reading
        for _ in 0..3 { self.pic.tick(); }
        let before = self.pic.cycle_balance(id);
        let r = self.pic.update_call(id, Principal::anonymous(), method, arg);
        for _ in 0..3 { self.pic.tick(); }
        let after = self.pic.cycle_balance(id);
        let res = match r {
            Ok(bytes) => decode_one::<BenchResult>(&bytes).unwrap_or_else(|e| BenchResult {
                ok: false, instructions: 0, error: Some(format!("decode: {e}")), detail: None
            }),
            Err(e) => BenchResult { ok: false, instructions: 0, error: Some(format!("reject: {}", e.reject_message)), detail: None },
        };
        (res, before.saturating_sub(after))
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut wasm_rs = None;
    let mut py_wasm = None;
    let mut honk_dirs = vec![];
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--py" => { py_wasm = Some(PathBuf::from(&args[i + 1])); i += 1; }
            a if wasm_rs.is_none() => wasm_rs = Some(PathBuf::from(a)),
            a => honk_dirs.push(PathBuf::from(a)),
        }
        i += 1;
    }
    let env = Env { pic: PocketIcBuilder::new().with_application_subnet().build() };
    let mut out = vec![];
    let mut rng = StdRng::seed_from_u64(42);

    // ---- synthetic Groth16 proofs for several public-input counts
    let mut g16 = vec![];
    for n in [1usize, 8, 24] {
        let ws: Vec<Fr> = (0..n).map(|_| Fr::rand(&mut rng)).collect();
        let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(Squares(ws.clone()), &mut rng).unwrap();
        let proof = Groth16::<Bn254>::prove(&pk, Squares(ws.clone()), &mut rng).unwrap();
        let pubs: Vec<Fr> = ws.iter().map(|w| *w * *w).collect();
        assert!(Groth16::<Bn254>::verify(&vk, &pubs, &proof).unwrap());
        if let Ok(dir) = std::env::var("G16_DUMP") {
            fs::write(format!("{dir}/groth16_n{n}.json"), groth16_json(&vk, &proof, &pubs)).unwrap();
        }
        g16.push((n, vk, proof, pubs));
    }
    if std::env::var("G16_DUMP_ONLY").is_ok() {
        return;
    }

    if let Some(p) = &wasm_rs {
        let wasm = fs::read(p).unwrap();
        let id = env.install(&wasm);
        let (r, c) = env.call(id, "noop", encode_args(()).unwrap());
        out.push(json!({"impl":"rust","what":"noop","ok":r.ok,"instructions":r.instructions,"cycles":c.to_string()}));
        for (n, vk, proof, pubs) in &g16 {
            let (r, c) = env.call(id, "groth16_set_vk", encode_args((ser(vk, Compress::No),)).unwrap());
            out.push(json!({"impl":"rust","what":"groth16_set_vk","n_pub":n,"ok":r.ok,"instructions":r.instructions,"cycles":c.to_string(),"err":r.error}));
            for compressed in [true, false] {
                let c_ = if compressed { Compress::Yes } else { Compress::No };
                let arg = encode_args((ser(proof, c_), compressed, ser(pubs, Compress::No))).unwrap();
                let (r, c) = env.call(id, "groth16_verify", arg);
                out.push(json!({"impl":"rust","what":"groth16_verify","n_pub":n,"compressed_proof":compressed,"ok":r.ok,"instructions":r.instructions,"cycles":c.to_string(),"err":r.error}));
            }
            // a wrong public input must fail
            let mut bad = pubs.clone();
            bad[0] += Fr::from(1u64);
            let (r, _) = env.call(id, "groth16_verify", encode_args((ser(proof, Compress::Yes), true, ser(&bad, Compress::No))).unwrap());
            out.push(json!({"impl":"rust","what":"groth16_verify_tampered","n_pub":n,"ok":r.ok,"instructions":r.instructions,"err":r.error}));
            let (r, c) = env.call(id, "groth16_verify_with_vk", encode_args((ser(vk, Compress::No), ser(proof, Compress::Yes), ser(pubs, Compress::No))).unwrap());
            out.push(json!({"impl":"rust","what":"groth16_verify_with_vk","n_pub":n,"ok":r.ok,"instructions":r.instructions,"cycles":c.to_string(),"err":r.error}));
        }
        for d in &honk_dirs {
            let vk = fs::read(d.join("vk")).unwrap();
            let proof = fs::read(d.join("proof")).unwrap();
            let pubs = fs::read(d.join("pubs")).unwrap_or_default();
            let zk = d.join("zk").exists();
            let log_n = u64::from_be_bytes(vk[24..32].try_into().unwrap());
            env.call(id, "honk_set_vk", encode_args((vk.clone(),)).unwrap());
            let (r, c) = env.call(id, "honk_verify", encode_args((proof.clone(), zk, pubs.clone())).unwrap());
            out.push(json!({"impl":"rust","what":"honk_verify","fixture":d.display().to_string(),"zk":zk,"log_n":log_n,"proof_bytes":proof.len(),"vk_bytes":vk.len(),"n_pub_words":pubs.len()/32,"ok":r.ok,"instructions":r.instructions,"cycles":c.to_string(),"err":r.error}));
            let mut bad = proof.clone();
            let k = bad.len() / 2;
            bad[k] ^= 1;
            let (r, _) = env.call(id, "honk_verify", encode_args((bad, zk, pubs.clone())).unwrap());
            out.push(json!({"impl":"rust","what":"honk_verify_tampered","fixture":d.display().to_string(),"ok":r.ok,"instructions":r.instructions,"err":r.error}));
        }
    }

    if let Some(p) = &py_wasm {
        let wasm = fs::read(p).unwrap();
        let id = env.install(&wasm);
        for k in 0..3 {
            let (r, c) = env.call(id, "noop", encode_args(()).unwrap());
            out.push(json!({"impl":"basilisk","what":format!("noop#{k}"),"ok":r.ok,"instructions":r.instructions,"cycles":c.to_string(),"err":r.error}));
        }
        for (n, vk, proof, pubs) in &g16 {
            let j = groth16_json(vk, proof, pubs);
            let (r, c) = env.call(id, "groth16_verify", encode_args((j,)).unwrap());
            out.push(json!({"impl":"basilisk","what":"groth16_verify","n_pub":n,"ok":r.ok,"instructions":r.instructions,"cycles":c.to_string(),"err":r.error,"detail":r.detail}));
        }
        for what in ["rsa4096_pkcs1_sha256_verify", "ecdsa_p256_sha256_verify", "ecdsa_p256_tampered", "sha256_64k"] {
            let (r, c) = env.call(id, "micro_bench", encode_args((what.to_string(),)).unwrap());
            out.push(json!({"impl":"basilisk","what":what,"ok":r.ok,"instructions":r.instructions,"cycles":c.to_string(),"err":r.error}));
        }
    }
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

/// Groth16 vk/proof/inputs as decimal affine coordinates (the snarkjs layout), for the Python verifier.
fn groth16_json(vk: &ark_groth16::VerifyingKey<Bn254>, proof: &ark_groth16::Proof<Bn254>, pubs: &[Fr]) -> String {
    use ark_ec::AffineRepr;
    fn g1(p: &ark_bn254::G1Affine) -> serde_json::Value {
        let (x, y) = p.xy().unwrap();
        json!([x.to_string(), y.to_string()])
    }
    fn g2(p: &ark_bn254::G2Affine) -> serde_json::Value {
        let (x, y) = p.xy().unwrap();
        json!([[x.c0.to_string(), x.c1.to_string()], [y.c0.to_string(), y.c1.to_string()]])
    }
    json!({
        "vk": {"alpha": g1(&vk.alpha_g1), "beta": g2(&vk.beta_g2), "gamma": g2(&vk.gamma_g2), "delta": g2(&vk.delta_g2),
               "ic": vk.gamma_abc_g1.iter().map(g1).collect::<Vec<_>>()},
        "proof": {"a": g1(&proof.a), "b": g2(&proof.b), "c": g1(&proof.c)},
        "pubs": pubs.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
    }).to_string()
}
