//! Verification of UltraHonk proofs (Barretenberg v5 format, Keccak transcript) against the verification keys the
//! controllers stored by `circuit_id`, with zkVerify's `ultrahonk-no-std`.
//!
//! A key is registered for one flavour, `zk` or `plain`: the same key would verify both, but only ZK proofs hide the
//! witness, so a phone that sent plain proofs by mistake is refused rather than publishing passport data in a proof.
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use ultrahonk_no_std::key::VerificationKey;

use crate::rules::{is_authorised, valid_circuit_id, Ctx};
use crate::state::{State, StoredVk};
use crate::types::{ApiResult, Flavour, VkInfo};

/// Keys are 1,888 bytes.
const MAX_VK_BYTES: usize = 16 * 1024;

fn hex8(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Store (or replace) the verification key of `circuit_id`. Returns the key's sha256.
pub fn set_vk(s: &mut State, ctx: &Ctx, circuit_id: &str, vk: Vec<u8>, flavour: Flavour) -> ApiResult<Vec<u8>> {
    if !is_authorised(ctx, "set_vk") {
        return Err("not authorised: only controllers may change verification keys".into());
    }
    if !valid_circuit_id(circuit_id) {
        return Err("invalid circuit_id: use 1-64 of [a-z0-9_]".into());
    }
    if vk.len() > MAX_VK_BYTES {
        return Err(format!("verification key too large: {} bytes", vk.len()));
    }
    let parsed = VerificationKey::<()>::try_from(&vk[..]).map_err(|e| format!("invalid verification key: {e}"))?;
    let num_public_inputs = parsed
        .combined_input_size
        .checked_sub(8)
        .ok_or("invalid verification key: fewer inputs than the pairing point object")?;
    let sha256 = Sha256::digest(&vk).to_vec();
    let entry = StoredVk {
        vk: ByteBuf::from(vk),
        sha256: ByteBuf::from(sha256.clone()),
        flavour,
        log_n: parsed.log_circuit_size,
        num_public_inputs,
        set_at_ns: ctx.now,
        set_by: ctx.caller,
    };
    let log_n = parsed.log_circuit_size;
    let summary = match s.vkeys.insert(circuit_id.to_string(), entry) {
        Some(old) => format!(
            "{circuit_id}: replaced {} ({:?}) with {} ({flavour:?}), log_n {log_n}",
            hex8(&old.sha256),
            old.flavour,
            hex8(&sha256)
        ),
        None => format!("{circuit_id}: added {} ({flavour:?}), log_n {log_n}, {num_public_inputs} public inputs", hex8(&sha256)),
    };
    s.append_log(ctx.now, ctx.caller, "set_vk", summary, &sha256);
    Ok(sha256)
}

pub fn remove_vk(s: &mut State, ctx: &Ctx, circuit_id: &str) -> ApiResult<()> {
    if !is_authorised(ctx, "remove_vk") {
        return Err("not authorised: only controllers may change verification keys".into());
    }
    let old = s.vkeys.remove(&circuit_id.to_string()).ok_or_else(|| format!("unknown circuit_id {circuit_id}"))?;
    s.append_log(ctx.now, ctx.caller, "remove_vk", format!("{circuit_id}: removed {}", hex8(&old.sha256)), &old.sha256);
    Ok(())
}

pub fn vkeys(s: &State) -> Vec<VkInfo> {
    s.vkeys
        .iter()
        .map(|e| {
            let v = e.value();
            VkInfo {
                circuit_id: e.key().clone(),
                sha256: v.sha256,
                flavour: v.flavour,
                log_n: v.log_n,
                num_public_inputs: v.num_public_inputs,
                set_at_ns: v.set_at_ns,
            }
        })
        .collect()
}

/// The stored key itself, so anyone can compare it with the key built from the published circuit.
pub fn vk(s: &State, circuit_id: &str) -> Option<ByteBuf> {
    s.vkeys.get(&circuit_id.to_string()).map(|v| v.vk)
}

/// Verify `proof` for `circuit_id`. `public_inputs` is the concatenation of 32-byte big-endian field elements.
#[cfg(not(feature = "mock-verifier"))]
pub fn verify(s: &State, circuit_id: &str, proof: &[u8], public_inputs: &[u8]) -> Result<(), String> {
    use ultrahonk_no_std::{ProofType, PUB_SIZE};
    /// Real proofs are 7-11 KB.
    const MAX_PROOF_BYTES: usize = 64 * 1024;
    const MAX_PUBLIC_INPUTS: usize = 256;

    if proof.len() > MAX_PROOF_BYTES {
        return Err(format!("proof too large: {} bytes", proof.len()));
    }
    if public_inputs.len() % PUB_SIZE != 0 || public_inputs.len() / PUB_SIZE > MAX_PUBLIC_INPUTS {
        return Err("public_inputs must be at most 256 words of 32 bytes".into());
    }
    let stored = s.vkeys.get(&circuit_id.to_string()).ok_or_else(|| format!("unknown circuit_id {circuit_id}"))?;
    let inputs: Vec<[u8; PUB_SIZE]> =
        public_inputs.chunks_exact(PUB_SIZE).map(|c| c.try_into().expect("a chunk of 32 bytes")).collect();
    let proof = match stored.flavour {
        Flavour::Zk => ProofType::ZK(proof.into()),
        Flavour::Plain => ProofType::Plain(proof.into()),
    };
    ultrahonk_no_std::verify::<()>(&stored.vk, &proof, &inputs).map_err(|e| format!("proof rejected: {e}"))
}

/// TEST DOUBLE (feature `mock-verifier`): checks no proof. A "proof" is accepted when it equals
/// sha256("ipp/mock-proof/v1" || u32be(len(circuit_id)) || circuit_id || public_inputs), so a test that changes a
/// public input after "proving" is still caught, as the real verifier would. The proof `trap` panics, as a bug in a
/// verifier would.
#[cfg(feature = "mock-verifier")]
pub fn verify(_: &State, circuit_id: &str, proof: &[u8], public_inputs: &[u8]) -> Result<(), String> {
    if proof == b"trap" {
        panic!("mock verifier: trap requested");
    }
    let mut hasher = Sha256::new();
    hasher.update(b"ipp/mock-proof/v1");
    hasher.update((circuit_id.len() as u32).to_be_bytes());
    hasher.update(circuit_id.as_bytes());
    hasher.update(public_inputs);
    if proof == hasher.finalize().as_slice() {
        Ok(())
    } else {
        Err("mock verifier: proof does not match the public inputs".into())
    }
}

#[cfg(all(test, not(feature = "mock-verifier")))]
mod tests {
    use super::*;
    use crate::test_support::{controller_ctx, new_state, verifier_fixture};

    fn state_with(circuit_id: &str, fixture: &str, flavour: Flavour) -> State {
        let mut s = new_state(true);
        set_vk(&mut s, &controller_ctx(), circuit_id, verifier_fixture(fixture, "vk"), flavour).unwrap();
        s
    }

    #[test]
    fn real_proofs_verify_and_the_flavour_is_enforced() {
        let (proof, inputs) = (verifier_fixture("zk_log12", "proof"), verifier_fixture("zk_log12", "pubs"));
        let s = state_with("c", "zk_log12", Flavour::Zk);
        assert_eq!(verify(&s, "c", &proof, &inputs), Ok(()));
        assert!(verify(&s, "c", &verifier_fixture("plain_log12", "proof"), &inputs).is_err());
        assert_eq!(verify(&s, "other", &proof, &inputs), Err("unknown circuit_id other".into()));
        assert!(verify(&s, "c", &proof, &inputs[..31]).is_err());
        let plain = state_with("c", "plain_log12", Flavour::Plain);
        assert_eq!(verify(&plain, "c", &verifier_fixture("plain_log12", "proof"), &inputs), Ok(()));
        assert!(verify(&plain, "c", &proof, &inputs).is_err());
    }

    /// The proof comes from anyone, and a panic would undo the whole call, the counted attempt included (see
    /// docs/THREAT_MODEL.md). No change of a valid proof may do more than be rejected: each of its 32-byte words is
    /// tried with one bit flipped, as zero, as the largest number, and as the field's and the curve's modulus (values
    /// a decoder must refuse, not reduce or unwrap); so are cut and extended proofs.
    #[test]
    fn no_changed_proof_is_accepted_or_panics() {
        const BN254_R: [u8; 32] = crate::crypto::poseidon2::FIELD_MODULUS;
        let bn254_q: [u8; 32] = [
            0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d, 0x97, 0x81,
            0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
        ];
        let (proof, inputs) = (verifier_fixture("zk_log12", "proof"), verifier_fixture("zk_log12", "pubs"));
        let s = state_with("c", "zk_log12", Flavour::Zk);
        assert_eq!(proof.len() % 32, 0);
        let mut tried = 0;
        for start in (0..proof.len()).step_by(32) {
            let word: [u8; 32] = proof[start..start + 32].try_into().unwrap();
            let mut flipped = word;
            flipped[31] ^= 1;
            for value in [flipped, [0; 32], [0xff; 32], BN254_R, bn254_q] {
                if value == word {
                    continue;
                }
                let mut changed = proof.clone();
                changed[start..start + 32].copy_from_slice(&value);
                assert!(verify(&s, "c", &changed, &inputs).is_err(), "word at {start} set to {value:02x?}");
                tried += 1;
            }
        }
        assert!(tried > 1000, "{tried}");
        for length in [0, 1, 31, 32, proof.len() - 32, proof.len() - 1, proof.len() + 1, proof.len() + 32] {
            let mut changed = proof.clone();
            changed.resize(length, 0);
            assert!(verify(&s, "c", &changed, &inputs).is_err(), "length {length}");
        }
        for value in [[0u8; 32], [0xff; 32], BN254_R] {
            assert!(verify(&s, "c", &proof, &value).is_err());
        }
    }

    #[test]
    fn keys_are_checked_and_logged() {
        let mut s = new_state(true);
        let ctx = controller_ctx();
        let key = verifier_fixture("zk_log12", "vk");
        assert!(set_vk(&mut s, &ctx, "Request", key.clone(), Flavour::Zk).unwrap_err().contains("invalid circuit_id"));
        assert!(set_vk(&mut s, &ctx, "x", key[..100].to_vec(), Flavour::Zk).unwrap_err().contains("invalid verification key"));
        let stranger = Ctx { caller_is_controller: false, ..ctx };
        assert!(set_vk(&mut s, &stranger, "x", key.clone(), Flavour::Zk).unwrap_err().contains("not authorised"));
        assert!(remove_vk(&mut s, &stranger, "x").unwrap_err().contains("not authorised"));
        let installed = s.log.len();
        assert_eq!(vkeys(&s).len(), 0, "nothing was stored");

        let sha256 = set_vk(&mut s, &ctx, "x", key.clone(), Flavour::Zk).unwrap();
        assert_eq!(sha256, Sha256::digest(&key).to_vec());
        set_vk(&mut s, &ctx, "x", key.clone(), Flavour::Plain).unwrap();
        assert_eq!(vkeys(&s).len(), 1);
        assert_eq!(vk(&s, "x").unwrap().to_vec(), key);
        remove_vk(&mut s, &ctx, "x").unwrap();
        assert!(remove_vk(&mut s, &ctx, "x").unwrap_err().contains("unknown circuit_id"));
        let log: Vec<_> = (installed..s.log.len()).map(|i| s.log.get(&i).unwrap()).collect();
        assert_eq!(log.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["set_vk", "set_vk", "remove_vk"]);
        assert!(log[0].summary.starts_with("x: added ") && log[0].summary.contains("log_n 12, 1 public inputs"), "{}", log[0].summary);
        assert!(log[1].summary.contains("replaced") && log[1].summary.contains("(Zk) with"), "{}", log[1].summary);
        assert!(log.iter().all(|e| e.sha256.to_vec() == sha256));
    }
}
