//! Phase-0 spike: what does verifying a proof cost inside a Rust canister?
//! Every method returns the instructions it used (ic0.performance_counter(0)), measured from method entry,
//! so the figure includes argument decoding of the proof but not the fixed per-message overhead.
use std::cell::RefCell;

use ark_bn254::{Bn254, Fr};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, Compress, Validate};
use candid::{CandidType, Deserialize};
use ultrahonk_no_std::{verify as honk_verify_raw, ProofType};

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct BenchResult {
    pub ok: bool,
    pub instructions: u64,
    pub error: Option<String>,
}

thread_local! {
    static G16_PVK: RefCell<Option<PreparedVerifyingKey<Bn254>>> = const { RefCell::new(None) };
    static HONK_VK: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

fn counter() -> u64 {
    ic_cdk::api::performance_counter(0)
}

fn done(start: u64, r: Result<bool, String>) -> BenchResult {
    let instructions = counter() - start;
    match r {
        Ok(ok) => BenchResult { ok, instructions, error: None },
        Err(e) => BenchResult { ok: false, instructions, error: Some(e) },
    }
}

fn de<T: CanonicalDeserialize>(b: &[u8], compressed: bool) -> Result<T, String> {
    let c = if compressed { Compress::Yes } else { Compress::No };
    T::deserialize_with_mode(b, c, Validate::Yes).map_err(|e| format!("{e:?}"))
}

fn inputs(b: &[u8]) -> Result<Vec<Fr>, String> {
    Vec::<Fr>::deserialize_with_mode(b, Compress::No, Validate::Yes).map_err(|e| format!("{e:?}"))
}

/// Store and prepare a Groth16 verifying key (done once per circuit, at registry update time).
#[ic_cdk::update]
fn groth16_set_vk(vk: Vec<u8>) -> BenchResult {
    let start = counter();
    let r = de::<VerifyingKey<Bn254>>(&vk, false).map(|vk| {
        let pvk = ark_groth16::prepare_verifying_key(&vk);
        G16_PVK.with(|p| *p.borrow_mut() = Some(pvk));
        true
    });
    done(start, r)
}

/// Verify a Groth16 proof against the stored key. `proof` is arkworks-serialized (compressed or not, both validated:
/// points on curve and, for G2, in the subgroup); `pubs` is an uncompressed Vec<Fr>.
#[ic_cdk::update]
fn groth16_verify(proof: Vec<u8>, compressed: bool, pubs: Vec<u8>) -> BenchResult {
    let start = counter();
    let r = (|| {
        let proof: Proof<Bn254> = de(&proof, compressed)?;
        let pubs = inputs(&pubs)?;
        G16_PVK.with(|p| {
            let p = p.borrow();
            let pvk = p.as_ref().ok_or("no vk")?;
            Groth16::<Bn254>::verify_proof(pvk, &proof, &pubs).map_err(|e| format!("{e:?}"))
        })
    })();
    done(start, r)
}

/// Same as groth16_verify but parses and prepares the key inside the call (worst case, no cached key).
#[ic_cdk::update]
fn groth16_verify_with_vk(vk: Vec<u8>, proof: Vec<u8>, pubs: Vec<u8>) -> BenchResult {
    let start = counter();
    let r = (|| {
        let vk: VerifyingKey<Bn254> = de(&vk, false)?;
        let pvk = ark_groth16::prepare_verifying_key(&vk);
        let proof: Proof<Bn254> = de(&proof, true)?;
        let pubs = inputs(&pubs)?;
        Groth16::<Bn254>::verify_proof(&pvk, &proof, &pubs).map_err(|e| format!("{e:?}"))
    })();
    done(start, r)
}

#[ic_cdk::update]
fn honk_set_vk(vk: Vec<u8>) -> BenchResult {
    let start = counter();
    HONK_VK.with(|v| *v.borrow_mut() = Some(vk));
    done(start, Ok(true))
}

/// Verify an UltraHonk (Keccak transcript, bb v5) proof; `pubs` is the concatenation of 32-byte big-endian fields.
#[ic_cdk::update]
fn honk_verify(proof: Vec<u8>, zk: bool, pubs: Vec<u8>) -> BenchResult {
    let start = counter();
    let r = (|| {
        if pubs.len() % 32 != 0 {
            return Err("pubs length".to_string());
        }
        let pubs: Vec<[u8; 32]> = pubs.chunks_exact(32).map(|c| c.try_into().unwrap()).collect();
        let p = if zk { ProofType::ZK(proof.into_boxed_slice()) } else { ProofType::Plain(proof.into_boxed_slice()) };
        HONK_VK.with(|v| {
            let v = v.borrow();
            let vk = v.as_ref().ok_or("no vk")?;
            match honk_verify_raw::<()>(vk, &p, &pubs) {
                Ok(()) => Ok(true),
                Err(e) => Err(format!("{e:?}")),
            }
        })
    })();
    done(start, r)
}

/// Baseline: an empty method, to separate the fixed cost from the verification.
#[ic_cdk::update]
fn noop() -> BenchResult {
    let start = counter();
    done(start, Ok(true))
}

ic_cdk::export_candid!();
