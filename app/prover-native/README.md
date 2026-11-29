# The on-device prover

`libippprover.so` for arm64-v8a: it takes a circuit compiled by nargo and its inputs, and returns an UltraHonk proof
that the verifier canister accepts. Everything in it is built from source here (R12). The app calls it through
[`NativeProver.kt`](../android/src/main/kotlin/org/smartsocialcontracts/passportproof/prover/NativeProver.kt):

| Function | What it returns |
|---|---|
| `version()` | `"bb 5.2.1 / acvm 1.0.0"` |
| `prove(circuitJson, inputsJson, srsPath, threads)` | The proof length as 4 bytes big-endian, the proof, then the public inputs as 32-byte words: what `bb prove -t evm` makes (zero-knowledge, Keccak transcript) |
| `verificationKey(circuitJson, srsPath)` | What `bb write_vk -t evm` makes |
| `poseidon2Hash(inputs)` | Noir's `Poseidon2::hash` of n 32-byte field elements |
| `merklePath(leaves, index, depth)` | The siblings of a leaf, bottom-up: `ipp_crypto.merkle.path` |

**It has not run on a phone yet.** No device was available. What is tested is the same Rust and C++ code built for
x86-64 Linux, and that the arm64 library compiles, links and comes out byte for byte the same twice.

## What is built from what

| Part | Source | Pinned by |
|---|---|---|
| Witness generation | `acvm`, `noirc_abi`, `bn254_blackbox_solver` of noir v1.0.0 (commit `275d3ab`), which is nargo 1.0.0 | `Cargo.lock`; `check-lock.py` checks that every crates.io package in it is the one noir's own lock file names |
| Proving | Barretenberg from aztec-packages v5.2.1 (commit `20a3987`), `barretenberg/cpp/src` | `sources.lock`: commit and sha256 of the checkout |
| Barretenberg's dependencies | msgpack-c, tracy (headers only), libdeflate, nlohmann/json (headers only), at the commits Barretenberg's CMake names | `sources.lock` |
| Compiler and linker | NDK r27b (27.1.12297006): clang 18, lld, its static libc++ | `TOOLCHAIN`: sha256 of the archive |
| Rust | 1.99.1, with `rust-std` for `aarch64-linux-android` | `TOOLCHAIN`: sha256 of both archives |
| SRS | The first 2^18 G1 points and the G2 point of Aztec's ceremony CRS | `srs.sh`: sha256 of both files |

Nothing prebuilt is linked in: no `libbb-external.a` from Aztec's releases, no JitPack, no `libc++_shared.so`.
The build downloads nothing but the archives and commits above, each checked before use.

[`build.rs`](build.rs) compiles Barretenberg itself, with the `cc` crate. Barretenberg's CMake is not used: its
configure step clones seven dependencies without checksums and needs CMake 3.24, and its Android preset builds
with Zig against a sysroot downloaded without a checksum. What `build.rs` compiles is the source set of CMake's
`bb-external` target (the static library Barretenberg offers to callers of `bbapi`) with the flags of its Android
release preset, and NDK clang compiles it unchanged. **Zig is not needed.**

One file is left out: `srs/factories/get_bn254_crs.cpp`, which downloads the SRS over plain HTTP when it is not
on disk. [`cpp/shim.cpp`](cpp/shim.cpp) replaces its one function that the rest links against with one that
fails, and the prover hands the SRS to Barretenberg from memory instead. `check-so.sh` then checks that the
library imports no socket function at all (R2).

The Rust side is small: [`src/witness.rs`](src/witness.rs) runs the ACVM as `nargo execute` does,
[`src/bb.rs`](src/bb.rs) sends `SrsInitSrs`, `CircuitComputeVk` and `CircuitProve` to Barretenberg's C entry
point `bbapi` as msgpack, with the settings of `bb -t evm`, [`src/hash.rs`](src/hash.rs) is the Poseidon2 sponge
and the Merkle path over the ACVM's own permutation, and [`src/java.rs`](src/java.rs) is the JNI side.

## Build

On a machine with nothing installed (about 4 GB of downloads and 45 minutes on four cores; this is what CI does):

```
app/prover-native/install-toolchain.sh ~/ipp-prover                   # NDK and Rust, sha256 checked
app/prover-native/fetch-sources.sh ~/ipp-prover/sources               # Barretenberg and its dependencies
export PATH=~/ipp-prover/rust/bin:$PATH ANDROID_NDK_HOME=~/ipp-prover/ndk IPP_NATIVE_SOURCES=~/ipp-prover/sources
app/prover-native/build.sh              # out/jniLibs/arm64-v8a/libippprover.so, where the app's Gradle build takes it from
```

`build.sh` ends with [`check-so.sh`](check-so.sh): the library exports exactly the JNI functions `NativeProver.kt`
declares, imports no network function, needs only `libc`, `libm` and `libdl`, is stripped, has no build id, and
is aligned for 16 KiB pages. The NDK's linker strips it (`strip = true` in `Cargo.toml`), so Gradle must not, and
the app's build says so.

On the maintainers' laptop the NDK and Rust are already there, and third-party code is built inside
[`sandbox.sh`](sandbox.sh) (BRIEF.md section 3), which sets the same variables:

```
app/prover-native/sandbox.sh bash -c 'app/prover-native/fetch-sources.sh $B/sources && app/prover-native/build.sh $B/out/jniLibs'
```

## SRS

```
app/prover-native/srs.sh <dir>     # bn254_g1.dat (16 MiB) and bn254_g2.dat (128 bytes), or checks the ones in <dir>
```

The files are byte ranges of `g1.dat` and `g2.dat` on the ceremony's host, in the layout Barretenberg reads, and
`srs.sh` fails unless they have the recorded sha256. The app ships them in the APK and passes their directory as
`srsPath`. They are checked in three ways: against that sha256; by Barretenberg at load, which compares the first
two G1 points and the G2 point with the ceremony's; and by a host test, which compresses the G1 points and has
Barretenberg check them against the chunk hashes compiled into it.

2^18 points serve circuits of up to 2^18 gates. The largest circuit of decision 0001 has 204,744.

## Tests

```
circuits/install-toolchain.sh <dir on PATH>            # the pinned nargo and bb
app/prover-native/test-host.sh <work-dir>
```

builds the same crate for the host and, for each circuit below, checks that

- the witness is byte for byte the one `nargo execute` writes;
- the verification key is byte for byte the one `bb write_vk -t evm` writes;
- the public inputs are those of `bb prove -t evm` on the same witness;
- the proof is accepted by `bb verify -t evm` and by `circuits/verifier-check` (the canister's verifier crate),
  and a proof with one bit changed is rejected by both;
- wrong inputs are refused with the circuit's own assertion message.

`poseidon2Hash` and the tree node are checked against what `nargo execute` computed
(`crypto-py/tests/vectors/noir.json`), and `merklePath` against the root of the whole tree.
The script then loads the library into a JVM and calls every function through JNI ([`tests/jni`](tests/jni)).

The host build compiles Barretenberg with the NDK's clang too, against the machine's own libstdc++, which must
be version 13 or newer: Ubuntu 24.04, as in CI. `env.sh` passes `CXXFLAGS_x86_64_unknown_linux_gnu` on, for a
machine that keeps a newer libstdc++ elsewhere.

`proves_the_zkpassport_circuits_of_the_spike` is not run in CI. It proves four circuits of ZKPassport's, at the
sizes decision 0001 plans for, with the inputs of the phase-0 spike. Those inputs came out of a generator without
a licence (`spikes/proving/RESULTS.md`), so they are not in the repository:

```
IPP_TEST_ZKPASSPORT=<dir with name.json and name.gz> app/prover-native/test-host.sh <work-dir> --include-ignored
```

## Measured

On the maintainers' laptop (Ryzen 5 PRO 4650U, 6 cores), 29 Nov 2026, x86-64, 4 threads, one run each, while
other jobs kept the load between 10 and 18: read the times as rough. Every row passed every check above.

| Circuit | Witness | `prove()` | of which the key | `bb prove`, given the key |
|---|---:|---:|---:|---:|
| `toolchain_check` | 0.00 s | 0.07 s | 0.01 s | 0.08 s |
| `vectors` | 0.03 s | 0.79 s | 0.19 s | 0.81 s |
| `full_size` (228,685 gates) | 0.01 s | 4.94 s | 1.90 s | 6.20 s |
| ZKPassport `compare_age` | 0.27 s | 2.71 s | 1.03 s | 1.97 s |
| ZKPassport `data_check_integrity_sa_sha256_dg_sha256` | 0.07 s | 2.66 s | 0.97 s | 2.04 s |
| ZKPassport `sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256` | 0.36 s | 4.54 s | 1.66 s | 3.25 s |
| ZKPassport `sig_check_dsc_tbs_700_rsa_pkcs_4096_sha256` | 0.39 s | 7.02 s | 2.45 s | 4.90 s |

- `prove()` is the whole call: the witness, the verification key and the proof. `bb prove` is the pinned
  command on nargo's witness with the key already made; its time includes starting and loading the SRS.
  Although it derives the key on every call, `prove()` took at most 1.45 times as long as `bb prove`.
- "The key" is `verificationKey()` alone: about a third of the time of `prove()`, which derives the same key
  again. Shipping the key next to the circuit would save most of that (see "What is left").
- The process that proved the four ZKPassport circuits one after the other peaked at 425 MiB, with six threads:
  the test's two, the prover's, and its three workers.
- `libippprover.so` is 19,744,248 bytes (18.8 MiB; 7.3 MiB gzipped).
- Building it takes 11 minutes on this laptop with eight jobs (54 CPU minutes), nearly all of it Barretenberg.

There are no phone numbers. The estimate for a 4 GB phone in `spikes/proving/RESULTS.md` (3 to 5 times these
times) still stands, with the key added to each proof.

## Reproducibility

The arm64 library was built twice on the laptop, from the same commit. The second build had everything
different that a build could pick up: the paths of the checkout, the sources, the NDK, the Rust toolchain, cargo's
home and the target directory; the user, the host name, the locale (`tr_TR.UTF-8`), the time zone, the umask and
the number of jobs. **The two libraries are byte for byte equal.** CI repeats this on every change, on two
runner images (`arm64-a` on ubuntu-24.04, `arm64-b` on ubuntu-22.04), and fails on a difference. No difference
had to be left in.

What it took:

- no build id (`-Wl,--build-id=none`); it was the only input that could not be pinned;
- `-ffile-prefix-map` for the C++ sources and `--remap-path-prefix` for the crate, cargo's home and the target
  directory, so no path of the build machine is in the library (`strings` finds none);
- the source files in sorted order, one Rust codegen unit, LTO, and the symbols stripped by the linker;
- one compiler for everything that ends up in the library, pinned by checksum.

`SOURCE_DATE_EPOCH` is set, but nothing in the build reads the time.

## What is left

- **A run on a phone.** Load the library in the app, prove `toolchain_check` and one registration circuit, and
  verify the proofs on the host. Things only a device shows: whether bionic and the 16 KiB alignment are right,
  the proving time and peak memory on a 4 GB phone (R8), and thermal behaviour.
- **The registration and request circuits.** When they land in `circuits/`, add them to
  `proves_the_repository_circuits` in [`tests/prove.rs`](tests/prove.rs).
- **Packaging.** The app's build has to run `build.sh` and `srs.sh` before Gradle; `android.yml` does not yet.
  Until it does, the APK it builds has no prover.
- **The verification key on every call.** `prove` passes no key to Barretenberg, which then derives it each
  time. A `prove` that takes the key (shipped with the circuit, and checked against the canister's) would save
  about a third of the proving time.
