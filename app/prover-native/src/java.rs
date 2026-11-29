//! The JNI side of `org.smartsocialcontracts.passportproof.prover.NativeProver`.
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::ptr;

use jni::objects::{JByteArray, JObject, JString};
use jni::sys::{jbyteArray, jint, jstring};
use jni::JNIEnv;

/// Runs `work`. A failure or a panic becomes a Java `RuntimeException`, and the call returns null.
fn guarded<T>(
    env: &mut JNIEnv,
    work: impl FnOnce(&mut JNIEnv) -> Result<*mut T, String>,
) -> *mut T {
    let result = catch_unwind(AssertUnwindSafe(|| work(env)))
        .unwrap_or_else(|_| Err("the prover panicked".to_string()));
    result.unwrap_or_else(|message| {
        // If throwing fails, an exception is already pending, and Java sees that one.
        let _ = env.throw_new("java/lang/RuntimeException", message);
        ptr::null_mut()
    })
}

fn string(env: &mut JNIEnv, value: &JString) -> Result<String, String> {
    Ok(env.get_string(value).map_err(|e| e.to_string())?.into())
}

fn byte_array(env: &mut JNIEnv, bytes: &[u8]) -> Result<jbyteArray, String> {
    Ok(env
        .byte_array_from_slice(bytes)
        .map_err(|e| e.to_string())?
        .into_raw())
}

#[no_mangle]
pub extern "system" fn Java_org_smartsocialcontracts_passportproof_prover_NativeProver_version<
    'local,
>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
) -> jstring {
    guarded(&mut env, |env| {
        Ok(env
            .new_string(crate::VERSION)
            .map_err(|e| e.to_string())?
            .into_raw())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_smartsocialcontracts_passportproof_prover_NativeProver_prove<
    'local,
>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    circuit_json: JByteArray<'local>,
    inputs_json: JString<'local>,
    srs_path: JString<'local>,
    threads: jint,
) -> jbyteArray {
    guarded(&mut env, |env| {
        let circuit_json = env
            .convert_byte_array(&circuit_json)
            .map_err(|e| e.to_string())?;
        let inputs_json = string(env, &inputs_json)?;
        let srs_path = string(env, &srs_path)?;
        let threads = u32::try_from(threads).map_err(|_| "threads must be at least 1")?;
        let proof = crate::prove(&circuit_json, &inputs_json, Path::new(&srs_path), threads)?;
        byte_array(env, &proof.to_bytes())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_smartsocialcontracts_passportproof_prover_NativeProver_verificationKey<
    'local,
>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    circuit_json: JByteArray<'local>,
    srs_path: JString<'local>,
) -> jbyteArray {
    guarded(&mut env, |env| {
        let circuit_json = env
            .convert_byte_array(&circuit_json)
            .map_err(|e| e.to_string())?;
        let srs_path = string(env, &srs_path)?;
        let verification_key = crate::verification_key(&circuit_json, Path::new(&srs_path))?;
        byte_array(env, &verification_key)
    })
}

#[no_mangle]
pub extern "system" fn Java_org_smartsocialcontracts_passportproof_prover_NativeProver_poseidon2Hash<
    'local,
>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    inputs: JByteArray<'local>,
) -> jbyteArray {
    guarded(&mut env, |env| {
        let inputs = env.convert_byte_array(&inputs).map_err(|e| e.to_string())?;
        byte_array(env, &crate::poseidon2_hash(&inputs)?)
    })
}

#[no_mangle]
pub extern "system" fn Java_org_smartsocialcontracts_passportproof_prover_NativeProver_merklePath<
    'local,
>(
    mut env: JNIEnv<'local>,
    _this: JObject<'local>,
    leaves: JByteArray<'local>,
    index: jint,
    depth: jint,
) -> jbyteArray {
    guarded(&mut env, |env| {
        let leaves = env.convert_byte_array(&leaves).map_err(|e| e.to_string())?;
        let index = usize::try_from(index).map_err(|_| "no such leaf")?;
        let depth = usize::try_from(depth).map_err(|_| "no such leaf")?;
        byte_array(env, &crate::merkle_path(&leaves, index, depth)?)
    })
}
