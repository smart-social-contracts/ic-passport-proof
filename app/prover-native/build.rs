//! Compiles Barretenberg into the library, from the sources fetch-sources.sh checked.
//!
//! The source set is what Barretenberg's own CMake puts into `bb-external`, its static library for callers
//! of `bbapi` (barretenberg/cpp/src/CMakeLists.txt), and the flags are those of its Android release preset.
//! CMake itself is not used: its configure step downloads seven dependencies without checksums.
use std::env;
use std::path::{Path, PathBuf};

/// The module directories of `bb-external`, under barretenberg/cpp/src/barretenberg.
const MODULES: &[&str] = &[
    "bbapi",
    "chonk",
    "commitment_schemes",
    "common",
    "crypto/aes128",
    "crypto/blake2s",
    "crypto/keccak",
    "crypto/pedersen_commitment",
    "crypto/pedersen_hash",
    "crypto/poseidon2",
    "crypto/sha256",
    "dsl",
    "ecc",
    "eccvm",
    "env",
    "ext/starknet/crypto/poseidon",
    "flavor",
    "goblin",
    "goblin_avm",
    "honk",
    "hypernova",
    "multilinear_batching",
    "numeric",
    "op_queue",
    "polynomials",
    "relations",
    "srs",
    "stdlib/eccvm_verifier",
    "stdlib/encryption/aes128",
    "stdlib/hash/blake2s",
    "stdlib/hash/blake3s",
    "stdlib/hash/keccak",
    "stdlib/hash/poseidon2",
    "stdlib/hash/sha256",
    "stdlib/honk_verifier",
    "stdlib/primitives",
    "stdlib/translator_vm_verifier",
    "stdlib_circuit_builders",
    "sumcheck",
    "trace_to_polynomials",
    "transcript",
    "translator_vm",
    "ultra_honk",
    "vm2_stub",
];

/// Left out: the only file that opens a network connection (it downloads the SRS). cpp/shim.cpp replaces it.
const NO_NETWORK: &str = "srs/factories/get_bn254_crs.cpp";

const LIBDEFLATE: &[&str] = &[
    "lib/adler32.c",
    "lib/arm/cpu_features.c",
    "lib/crc32.c",
    "lib/deflate_compress.c",
    "lib/deflate_decompress.c",
    "lib/gzip_compress.c",
    "lib/gzip_decompress.c",
    "lib/utils.c",
    "lib/x86/cpu_features.c",
    "lib/zlib_compress.c",
    "lib/zlib_decompress.c",
];

fn main() {
    println!("cargo:rerun-if-env-changed=IPP_NATIVE_SOURCES");
    println!("cargo:rerun-if-changed=cpp/shim.cpp");
    let sources = PathBuf::from(
        env::var("IPP_NATIVE_SOURCES").expect("IPP_NATIVE_SOURCES is not set: build with build.sh"),
    );
    let bb = sources.join("aztec-packages/barretenberg/cpp/src");
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();

    let mut cpp = cc::Build::new();
    cpp.cpp(true)
        .std("gnu++20")
        .include(&bb)
        .include(sources.join("msgpack-c/include"))
        .include(sources.join("tracy/public"))
        .include(sources.join("libdeflate"))
        .include(sources.join("nlohmann-json/include"))
        .define("NDEBUG", None)
        .define("NO_PAR_ALGOS", None)
        .define("MSGPACK_NO_BOOST", None)
        .define("MSGPACK_USE_STD_VARIANT_ADAPTOR", None)
        .flag("-fvisibility=hidden")
        .flag("-pthread")
        .flag("-fbracket-depth=1024")
        .flag("-fconstexpr-steps=100000000");
    if arch == "x86_64" {
        // What Barretenberg's release binaries target; its assembly field arithmetic needs ADX and BMI2.
        cpp.flag("-march=skylake");
    } else {
        cpp.define("DISABLE_ASM", "1").define("DISABLE_ADX", None);
    }
    for module in MODULES {
        cpp.files(cpp_files(&bb.join("barretenberg").join(module)));
    }
    cpp.file("cpp/shim.cpp");
    if env::var("CARGO_CFG_TARGET_OS").unwrap() == "android" {
        // The NDK's static C++ runtime, so the APK needs no libc++_shared.so.
        cpp.cpp_link_stdlib("c++_static");
    }
    release_settings(&mut cpp, &sources);
    cpp.compile("barretenberg");

    let mut c = cc::Build::new();
    c.include(sources.join("libdeflate"));
    c.files(
        LIBDEFLATE
            .iter()
            .map(|file| sources.join("libdeflate").join(file)),
    );
    release_settings(&mut c, &sources);
    c.compile("deflate");

    if env::var("CARGO_CFG_TARGET_OS").unwrap() == "android" {
        // libc++_static leaves the ABI half to libc++abi, which must come after it on the link line.
        println!("cargo:rustc-link-lib=c++abi");
    }
}

/// The same code whatever the Cargo profile, and nothing in it that depends on where it was built.
fn release_settings(build: &mut cc::Build, sources: &Path) {
    build
        .opt_level(3)
        .debug(false)
        .warnings(false)
        .flag("-w")
        .flag(format!("-ffile-prefix-map={}=.", sources.display()));
}

/// Every .cpp file under `dir` that CMake's `barretenberg_module` would compile, in a fixed order.
fn cpp_files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        for entry in entries {
            let path = entry.unwrap().path();
            let name = path.to_string_lossy();
            if path.is_dir() {
                pending.push(path);
            } else if name.ends_with(".cpp")
                && ![".test.cpp", ".bench.cpp", ".fuzzer.cpp", NO_NETWORK]
                    .iter()
                    .any(|skip| name.ends_with(skip))
            {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}
