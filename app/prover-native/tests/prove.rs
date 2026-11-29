//! Host tests: the library proves the circuits of this repository, compiled by the pinned nargo, and its
//! output agrees with the pinned `nargo` and `bb` commands, with the verifier crate the canister uses, and with
//! the committed fixtures. test-host.sh sets everything up:
//!   IPP_TEST_CIRCUITS   a copy of the repository's circuits/ directory, toolchain_check and vectors executed
//!   IPP_TEST_FIXTURES   a copy of tests/circuits, compiled
//!   IPP_TEST_SRS        the directory srs.sh made
//!   nargo, bb, verifier-check   on PATH
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use std::{env, fs};

use noirc_abi::input_parser::Format;
use noirc_abi::Abi;

const THREADS: u32 = 4;

fn dir(variable: &str) -> PathBuf {
    PathBuf::from(
        env::var(variable).unwrap_or_else(|_| panic!("{variable} is not set: run test-host.sh")),
    )
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn gunzip(gzipped: &[u8]) -> Vec<u8> {
    let mut plain = Vec::new();
    flate2::read::GzDecoder::new(gzipped)
        .read_to_end(&mut plain)
        .unwrap();
    plain
}

fn abi(circuit: &[u8]) -> Abi {
    let artifact: serde_json::Value = serde_json::from_slice(circuit).unwrap();
    serde_json::from_value(artifact["abi"].clone()).unwrap()
}

/// A Prover.toml as the JSON the library takes.
fn inputs_from_toml(circuit: &[u8], prover_toml: &Path) -> String {
    let abi = abi(circuit);
    let inputs = Format::Toml
        .parse(&String::from_utf8(read(prover_toml)).unwrap(), &abi)
        .unwrap();
    Format::Json.serialize(&inputs, &abi).unwrap()
}

/// Runs a command, with as many threads as the library gets if it is `bb`.
fn succeeds(program: &str, arguments: &[&str]) -> bool {
    let mut command = Command::new(program);
    command
        .args(arguments)
        .env("HARDWARE_CONCURRENCY", THREADS.to_string());
    command
        .output()
        .unwrap_or_else(|e| panic!("{program}: {e}"))
        .status
        .success()
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Proves one circuit with the library and holds the result against the pinned commands, printing how long
/// each took (`prove()` includes the witness, and derives the key that `bb prove` is given):
/// - the witness is the one `nargo execute` wrote;
/// - the verification key is the one `bb write_vk -t evm` writes;
/// - the public inputs are those of `bb prove -t evm`, whose proof also verifies;
/// - the library's proof is accepted by `bb verify -t evm` and by the verifier crate, and a changed proof by neither.
/// Returns the proof and the verification key.
fn check(
    name: &str,
    circuit: &[u8],
    circuit_path: &Path,
    inputs_json: &str,
    nargo_witness: &Path,
) -> (ippprover::Proof, Vec<u8>) {
    let srs = dir("IPP_TEST_SRS");
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let cli = out.join("cli");
    fs::create_dir_all(&cli).unwrap();

    let started = Instant::now();
    let witness = ippprover::solve_witness(circuit, inputs_json).unwrap();
    let witness_time = started.elapsed();
    assert!(
        witness == gunzip(&read(nargo_witness)),
        "{name}: the witness differs from nargo's"
    );

    // The first call of the process also loads the SRS, so the proof is made before the key is timed.
    let started = Instant::now();
    let proof = ippprover::prove(circuit, inputs_json, &srs, THREADS).unwrap();
    let prove_time = started.elapsed();

    let started = Instant::now();
    let verification_key = ippprover::verification_key(circuit, &srs).unwrap();
    let key_time = started.elapsed();
    assert!(succeeds(
        "bb",
        &[
            "write_vk",
            "-t",
            "evm",
            "-b",
            path(circuit_path),
            "-o",
            path(&cli)
        ]
    ));
    assert!(
        verification_key == read(&cli.join("vk")),
        "{name}: the verification key differs from bb's"
    );

    let key = cli.join("vk");
    let started = Instant::now();
    assert!(succeeds(
        "bb",
        &[
            "prove",
            "-t",
            "evm",
            "-b",
            path(circuit_path),
            "-w",
            path(nargo_witness),
            "-k",
            path(&key),
            "-o",
            path(&cli)
        ]
    ));
    let bb_time = started.elapsed();
    assert!(
        proof.public_inputs == read(&cli.join("public_inputs")),
        "{name}: the public inputs differ from bb's"
    );
    assert!(
        verified(&key, &cli.join("proof"), &cli.join("public_inputs")),
        "{name}: bb's own proof is rejected"
    );

    let (proof_file, inputs_file) = (out.join("proof"), out.join("public_inputs"));
    fs::write(&proof_file, &proof.proof).unwrap();
    fs::write(&inputs_file, &proof.public_inputs).unwrap();
    assert!(
        verified(&key, &proof_file, &inputs_file),
        "{name}: the proof is rejected"
    );

    let mut changed = proof.proof.clone();
    changed[100] ^= 1;
    fs::write(&proof_file, &changed).unwrap();
    assert!(
        !verified(&key, &proof_file, &inputs_file),
        "{name}: a changed proof is accepted"
    );

    let framed = proof.to_bytes();
    assert_eq!(framed[..4], (proof.proof.len() as u32).to_be_bytes());
    assert_eq!(
        framed.len(),
        4 + proof.proof.len() + proof.public_inputs.len()
    );

    println!(
        "{name}: witness {:.2} s, prove() {:.2} s, verification key {:.2} s, `bb prove` with the key {:.2} s, \
         proof {} bytes, {} public inputs",
        witness_time.as_secs_f64(),
        prove_time.as_secs_f64(),
        key_time.as_secs_f64(),
        bb_time.as_secs_f64(),
        proof.proof.len(),
        proof.public_inputs.len() / 32,
    );
    (proof, verification_key)
}

/// Whether both verifiers accept, after checking that they agree.
fn verified(key: &Path, proof: &Path, public_inputs: &Path) -> bool {
    let (key, proof, public_inputs) = (path(key), path(proof), path(public_inputs));
    let by_bb = succeeds(
        "bb",
        &[
            "verify",
            "-t",
            "evm",
            "-k",
            key,
            "-p",
            proof,
            "-i",
            public_inputs,
        ],
    );
    let by_verifier_crate = succeeds("verifier-check", &[key, proof, public_inputs]);
    assert_eq!(
        by_bb, by_verifier_crate,
        "bb verify and the verifier crate disagree"
    );
    by_bb
}

/// A circuit of a nargo workspace that test-host.sh executed: target/<name>.json and .gz, <name>/Prover.toml.
fn check_package(workspace: &Path, name: &str) {
    let circuit_path = workspace.join("target").join(format!("{name}.json"));
    let circuit = read(&circuit_path);
    let inputs_json = inputs_from_toml(&circuit, &workspace.join(name).join("Prover.toml"));
    let nargo_witness = workspace.join("target").join(format!("{name}.gz"));
    check(name, &circuit, &circuit_path, &inputs_json, &nargo_witness);
}

#[test]
fn version_names_the_pinned_toolchain() {
    let toolchain = String::from_utf8(read(&dir("IPP_TEST_CIRCUITS").join("TOOLCHAIN"))).unwrap();
    let pinned = |key: &str| {
        let line = toolchain
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap();
        line.to_string()
    };
    assert_eq!(
        ippprover::VERSION,
        format!(
            "bb {} / acvm {}",
            pinned("BB_VERSION="),
            pinned("NARGO_VERSION=")
        )
    );
}

#[test]
fn proves_the_small_circuits() {
    let circuits = dir("IPP_TEST_CIRCUITS");
    check_package(&circuits, "toolchain_check");
    // Not a circuit of the protocol, but it runs the ZKPassport library code and our formats, and it prints.
    check_package(&circuits, "vectors");
}

/// Every registration and request proof of circuits/fixtures (the two synthetic passports), made again by the
/// library from the committed inputs. Besides the checks of `check`, the key and the public inputs must be the
/// committed ones, which the canister tests verify.
#[test]
fn proves_the_protocol_circuits_on_the_synthetic_passports() {
    let circuits = dir("IPP_TEST_CIRCUITS");
    let fixtures = circuits.join("fixtures");
    for profile in ["rsa_aa", "ecdsa_noaa"] {
        let manifest = read(&fixtures.join(format!("{profile}.json")));
        let manifest: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
        let proofs = ["registration", "requests"].map(|list| manifest[list].as_array().unwrap());
        for entry in proofs.into_iter().flatten() {
            let file = |key: &str| fixtures.join(entry[key].as_str().unwrap());
            let circuit_id = entry["circuit_id"].as_str().unwrap();
            let inputs_toml = file("inputs");
            let name = format!(
                "{profile}_{}",
                inputs_toml.file_name().unwrap().to_str().unwrap()
            );
            let name = name.trim_end_matches(".inputs.toml");

            // nargo's witness for these inputs, the way circuits/scripts/noir.py gets it.
            fs::copy(
                &inputs_toml,
                circuits.join("bin").join(circuit_id).join("Prover.toml"),
            )
            .unwrap();
            let mut nargo = Command::new("nargo");
            nargo
                .args(["execute", "--package", circuit_id, name])
                .current_dir(&circuits);
            assert!(
                nargo.output().unwrap().status.success(),
                "{name}: nargo execute failed"
            );

            let circuit_path = circuits.join("target").join(format!("{circuit_id}.json"));
            let circuit = read(&circuit_path);
            let inputs_json = inputs_from_toml(&circuit, &inputs_toml);
            let nargo_witness = circuits.join("target").join(format!("{name}.gz"));
            let (proof, key) = check(name, &circuit, &circuit_path, &inputs_json, &nargo_witness);

            let committed_key = fixtures.join(manifest["vks"][circuit_id].as_str().unwrap());
            assert!(
                key == read(&committed_key),
                "{name}: the key differs from the committed one"
            );
            assert!(
                proof.public_inputs == read(&file("public_inputs")),
                "{name}: the public inputs differ from the committed ones"
            );
        }
    }
}

#[test]
fn refuses_inputs_that_do_not_satisfy_the_circuit() {
    let circuit = read(&dir("IPP_TEST_FIXTURES").join("target/refusal.json"));
    let srs = dir("IPP_TEST_SRS");
    assert!(ippprover::prove(&circuit, r#"{"count": 2}"#, &srs, THREADS).is_ok());

    let error = ippprover::prove(&circuit, r#"{"count": 3}"#, &srs, THREADS)
        .err()
        .unwrap();
    assert_eq!(
        error,
        "the inputs do not satisfy the circuit: count is not two"
    );

    let error = ippprover::prove(&circuit, "{}", &srs, THREADS)
        .err()
        .unwrap();
    assert!(error.starts_with("inputs: "), "{error}");
}
