//! Checks a `bb prove -t evm` proof with the verifier crate the canister uses, natively.
//!
//!   verifier-check [--plain] <vk> <proof> <public_inputs>
//!
//! Exit status 0 if the proof verifies, 1 if it is rejected, 2 on a usage or file error.
//! `--plain` is for `-t evm-no-zk` proofs.
use std::{env, fs, process::ExitCode};

use ultrahonk_no_std::{verify, ProofType};

fn read(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn check(plain: bool, paths: &[String]) -> Result<Result<(), String>, String> {
    let [vk, proof, public_inputs] = paths else {
        return Err("usage: verifier-check [--plain] <vk> <proof> <public_inputs>".into());
    };
    let vk = read(vk)?;
    let proof = read(proof)?.into_boxed_slice();
    let public_inputs = read(public_inputs)?;
    if public_inputs.len() % 32 != 0 {
        return Err("public_inputs is not a sequence of 32-byte words".into());
    }
    let words: Vec<[u8; 32]> = public_inputs.chunks_exact(32).map(|w| w.try_into().unwrap()).collect();
    let proof = if plain { ProofType::Plain(proof) } else { ProofType::ZK(proof) };
    Ok(verify::<()>(&vk, &proof, &words).map_err(|e| format!("{e:?}")))
}

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().skip(1).collect();
    let plain = args.first().is_some_and(|a| a == "--plain");
    if plain {
        args.remove(0);
    }
    match check(plain, &args) {
        Ok(Ok(())) => {
            println!("verified");
            ExitCode::SUCCESS
        }
        Ok(Err(reason)) => {
            println!("rejected: {reason}");
            ExitCode::from(1)
        }
        Err(problem) => {
            eprintln!("{problem}");
            ExitCode::from(2)
        }
    }
}
