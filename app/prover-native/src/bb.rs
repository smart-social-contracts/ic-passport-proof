//! Barretenberg through its C entry point `bbapi`: one msgpack command in, one msgpack response out.
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Sender};
use std::sync::{Mutex, PoisonError};
use std::thread;

use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::Proof;

extern "C" {
    /// Barretenberg's entry point (bbapi/c_bind.cpp). It allocates the response, and the caller frees it.
    fn bbapi(input: *const u8, input_len: usize, output: *mut *mut u8, output_len: *mut usize);
    /// cpp/shim.cpp
    fn ipp_set_threads(threads: u32);
    fn free(pointer: *mut std::ffi::c_void);
}

/// The state of Barretenberg in this process. Calls hold the lock from start to end, so one runs at a time:
/// Barretenberg keeps its SRS and its request state in globals.
static BARRETENBERG: Mutex<Barretenberg> = Mutex::new(Barretenberg {
    thread: None,
    srs_dir: None,
});

struct Barretenberg {
    thread: Option<ProverThread>,
    /// The directory the SRS was loaded from. Barretenberg keeps the first SRS it is given.
    srs_dir: Option<PathBuf>,
}

/// The one thread that calls into Barretenberg.
///
/// Barretenberg expects a long-lived caller: it sizes its worker pool once per calling thread, and on Android
/// every thread that draws randomness opens /dev/urandom and never closes it. So the thread is kept between
/// calls, and replaced only when a call asks for another thread count.
struct ProverThread {
    threads: u32,
    jobs: Sender<Box<dyn FnOnce() + Send>>,
}

/// What the main thread of the `bb` command has. A JVM thread has 1 MiB or less.
const STACK_BYTES: usize = 8 << 20;

const G1_POINT_BYTES: usize = 64;

/// What `bb -t evm` selects: Keccak transcript, zero-knowledge.
const EVM: Settings = Settings {
    ipa_accumulation: false,
    oracle_hash_type: "keccak",
    disable_zk: false,
    optimized_solidity_verifier: false,
};

#[derive(Serialize)]
struct Settings {
    ipa_accumulation: bool,
    oracle_hash_type: &'static str,
    disable_zk: bool,
    optimized_solidity_verifier: bool,
}

#[derive(Serialize)]
struct SrsInitSrs<'a> {
    #[serde(with = "serde_bytes")]
    points_buf: &'a [u8],
    num_points: u32,
    #[serde(with = "serde_bytes")]
    g2_point: &'a [u8],
}

#[derive(Serialize)]
struct CircuitInput<'a> {
    name: &'static str,
    #[serde(with = "serde_bytes")]
    bytecode: &'a [u8],
    #[serde(with = "serde_bytes")]
    verification_key: &'a [u8],
}

#[derive(Serialize)]
struct CircuitInputNoVk<'a> {
    name: &'static str,
    #[serde(with = "serde_bytes")]
    bytecode: &'a [u8],
}

#[derive(Serialize)]
struct CircuitProve<'a> {
    circuit: CircuitInput<'a>,
    #[serde(with = "serde_bytes")]
    witness: &'a [u8],
    settings: Settings,
}

#[derive(Serialize)]
struct CircuitComputeVk<'a> {
    circuit: CircuitInputNoVk<'a>,
    settings: Settings,
}

/// Field elements arrive as 32-byte big-endian strings.
#[derive(Deserialize)]
struct CircuitProveResponse {
    public_inputs: Vec<ByteBuf>,
    proof: Vec<ByteBuf>,
}

#[derive(Deserialize)]
struct CircuitComputeVkResponse {
    bytes: ByteBuf,
}

#[derive(Deserialize)]
struct ErrorResponse {
    message: String,
}

impl ProverThread {
    fn start(threads: u32) -> Result<Self, String> {
        let (jobs, queue) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
        let run = move || {
            // SAFETY: sets a thread-local of this thread.
            unsafe { ipp_set_threads(threads) };
            for job in queue {
                job();
            }
        };
        thread::Builder::new()
            .name("prover".into())
            .stack_size(STACK_BYTES)
            .spawn(run)
            .map_err(|e| format!("prover thread: {e}"))?;
        Ok(ProverThread { threads, jobs })
    }
}

impl Barretenberg {
    /// Runs `work` on the prover thread and waits for its result.
    fn on_thread<T: Send + 'static>(
        &mut self,
        work: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let (reply, result) = mpsc::channel();
        let job = Box::new(move || {
            let _ = reply.send(work());
        });
        let sent = self
            .thread
            .as_ref()
            .is_some_and(|thread| thread.jobs.send(job).is_ok());
        match result.recv() {
            Ok(result) if sent => result,
            _ => {
                // The thread died in a panic. The next call starts another.
                self.thread = None;
                Err("the prover thread panicked".into())
            }
        }
    }
}

/// Runs `work` on the prover thread, with the SRS loaded and `threads` threads for Barretenberg.
/// Without a thread count, it keeps the one of the previous call, or uses every core.
pub(crate) fn run<T: Send + 'static>(
    srs_dir: &Path,
    threads: Option<u32>,
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let mut bb = BARRETENBERG.lock().unwrap_or_else(PoisonError::into_inner);

    let running = bb.thread.as_ref().map(|thread| thread.threads);
    let all_cores = || thread::available_parallelism().map_or(1, |cores| cores.get() as u32);
    let threads = threads.or(running).unwrap_or_else(all_cores);
    if threads == 0 {
        return Err("threads must be at least 1".into());
    }
    if running != Some(threads) {
        // Dropping the previous thread's sender ends it.
        bb.thread = Some(ProverThread::start(threads)?);
    }

    match bb.srs_dir.clone() {
        None => {
            let dir = srs_dir.to_path_buf();
            bb.on_thread(move || load_srs(&dir))?;
            bb.srs_dir = Some(srs_dir.to_path_buf());
        }
        Some(loaded) if loaded != srs_dir => {
            return Err(format!(
                "the SRS is already loaded from {}",
                loaded.display()
            ));
        }
        Some(_) => {}
    }
    bb.on_thread(work)
}

/// Reads `bn254_g1.dat` (64-byte points) and `bn254_g2.dat` from the directory, as Barretenberg lays them out.
fn load_srs(srs_dir: &Path) -> Result<(), String> {
    let read = |name: &str| {
        let path = srs_dir.join(name);
        std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let g1 = read("bn254_g1.dat")?;
    let g2 = read("bn254_g2.dat")?;
    if g1.is_empty() || g1.len() % G1_POINT_BYTES != 0 {
        return Err(format!(
            "bn254_g1.dat is {} bytes, not a list of 64-byte points",
            g1.len()
        ));
    }
    let num_points =
        u32::try_from(g1.len() / G1_POINT_BYTES).map_err(|_| "bn254_g1.dat is too large")?;
    // Barretenberg checks the first two G1 points and the hash of the G2 point against the ceremony's.
    let _: IgnoredAny = call(
        "SrsInitSrs",
        &SrsInitSrs {
            points_buf: &g1,
            num_points,
            g2_point: &g2,
        },
    )?;
    Ok(())
}

pub(crate) fn verification_key(bytecode: &[u8]) -> Result<Vec<u8>, String> {
    let request = CircuitComputeVk {
        circuit: CircuitInputNoVk {
            name: "circuit",
            bytecode,
        },
        settings: EVM,
    };
    let response: CircuitComputeVkResponse = call("CircuitComputeVk", &request)?;
    Ok(response.bytes.into_vec())
}

pub(crate) fn prove(bytecode: &[u8], witness: &[u8]) -> Result<Proof, String> {
    // Without a verification key in the request, Barretenberg derives it from the circuit as it proves.
    let request = CircuitProve {
        circuit: CircuitInput {
            name: "circuit",
            bytecode,
            verification_key: &[],
        },
        witness,
        settings: EVM,
    };
    let response: CircuitProveResponse = call("CircuitProve", &request)?;
    let concat = |words: Vec<ByteBuf>| words.into_iter().flat_map(ByteBuf::into_vec).collect();
    Ok(Proof {
        proof: concat(response.proof),
        public_inputs: concat(response.public_inputs),
    })
}

/// Sends one command. `bbapi` takes the list of its arguments, here the one command, and a command or a
/// response is the pair (name, fields).
fn call<Request: Serialize, Response: DeserializeOwned>(
    name: &str,
    request: &Request,
) -> Result<Response, String> {
    let mut input = Vec::new();
    ((name, request),)
        .serialize(&mut rmp_serde::Serializer::new(&mut input).with_struct_map())
        .map_err(|e| format!("{name}: {e}"))?;

    let mut output = std::ptr::null_mut();
    let mut output_len = 0;
    // SAFETY: `input` outlives the call; bbapi returns a malloc'ed buffer of `output_len` bytes, which is
    // copied and freed here. Callers hold BARRETENBERG, so no other call is running.
    let response = unsafe {
        bbapi(input.as_ptr(), input.len(), &mut output, &mut output_len);
        let response = std::slice::from_raw_parts(output, output_len).to_vec();
        free(output.cast());
        response
    };

    let decode_error = |e: rmp_serde::decode::Error| format!("{name}: unexpected response: {e}");
    let (kind, _): (String, IgnoredAny) = rmp_serde::from_slice(&response).map_err(decode_error)?;
    if kind == "ErrorResponse" {
        let (_, error): (String, ErrorResponse) =
            rmp_serde::from_slice(&response).map_err(decode_error)?;
        return Err(format!("{name}: {}", error.message));
    }
    let (_, fields): (String, Response) = rmp_serde::from_slice(&response).map_err(decode_error)?;
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Barretenberg carries the SHA-256 of every 2^17-point chunk of the ceremony's G1 points in their
    /// compressed form, and checks them when it is given compressed points. Our SRS, compressed, must pass
    /// that check and come back as the bytes srs.sh wrote.
    #[test]
    fn the_srs_matches_the_hashes_compiled_into_barretenberg() {
        #[derive(Deserialize)]
        struct SrsInitSrsResponse {
            points_buf: ByteBuf,
        }
        let srs_dir = PathBuf::from(
            std::env::var("IPP_TEST_SRS").expect("IPP_TEST_SRS is not set: run test-host.sh"),
        );
        let g1 = std::fs::read(srs_dir.join("bn254_g1.dat")).unwrap();
        let g2 = std::fs::read(srs_dir.join("bn254_g2.dat")).unwrap();
        // A compressed point is x with the parity of y in the top bit.
        let compressed: Vec<u8> = g1
            .chunks_exact(G1_POINT_BYTES)
            .flat_map(|point| {
                let mut x = point[..32].to_vec();
                x[0] |= (point[63] & 1) << 7;
                x
            })
            .collect();
        let num_points = (g1.len() / G1_POINT_BYTES) as u32;

        let _one_call_at_a_time = BARRETENBERG.lock().unwrap();
        let request = SrsInitSrs {
            points_buf: &compressed,
            num_points,
            g2_point: &g2,
        };
        let response: SrsInitSrsResponse = call("SrsInitSrs", &request).unwrap();
        assert!(response.points_buf.as_slice() == g1.as_slice());
    }
}
