//! SP1 adapter — host driver for the SP1 guest in `./program`.
//!
//! Mirrors the test surface of `binius-adapter` and `jolt-adapter` so the
//! same per-layer prove/verify wall time and peak RSS can be measured
//! side-by-side under `/usr/bin/time -l`. Baseline only for now:
//!
//!   target/release/sp1-adapter check_42
//!   target/release/sp1-adapter fib <n>
//!   target/release/sp1-adapter sha512
//!   target/release/sp1-adapter hmac
//!   target/release/sp1-adapter pbkdf2 <iterations>
//!
//! Run with `cargo run --release -- <args>`. The ELF is embedded at
//! build time (see ../build.rs), so no SP1 CLI is needed at runtime.
//!
//! Proof mode is chosen via `SP1_PROOF_MODE` (case-insensitive):
//!   - `core`        — default; STARK shards, fast, NOT zero-knowledge
//!   - `compressed`  — recursive STARK; constant-size, still NOT ZK
//!   - `plonk`       — Plonk wrap (BN254); ZK BUT NOT post-quantum
//!   - `groth16`     — Groth16 wrap (BN254); ZK BUT NOT post-quantum
//!
//! Per SP1's official security docs, the core STARK proof is *not*
//! zero-knowledge; only the BN254 SNARK wraps add hiding, at the cost
//! of post-quantum security. For ShorStop's PQ recovery threat model,
//! that means SP1's hidable modes break the project assumption.

use std::time::Instant;
use tracing::info;

use sp1_sdk::{
    blocking::{ProveRequest, Prover, ProverClient},
    include_elf, Elf, ProvingKey, SP1ProofMode, SP1Stdin,
};

/// Resolve the proof mode from `SP1_PROOF_MODE`. Defaults to `Core` so
/// `cargo run --release` matches the SP1 template's behavior and the
/// non-ZK / non-hiding nature is the obvious default — the hidable
/// modes have to be opted into explicitly because they cost PQ safety.
fn resolve_proof_mode() -> SP1ProofMode {
    match std::env::var("SP1_PROOF_MODE")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "compressed" => SP1ProofMode::Compressed,
        "plonk" => SP1ProofMode::Plonk,
        "groth16" => SP1ProofMode::Groth16,
        _ => SP1ProofMode::Core,
    }
}

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const ELF: Elf = include_elf!("sp1-adapter-program");

const TAG_CHECK_42: u8 = 0;
const TAG_FIB: u8 = 1;
const TAG_SHA512: u8 = 2;
const TAG_HMAC_SHA512: u8 = 3;
const TAG_PBKDF2: u8 = 4;

fn run_check_42() {
    let client = ProverClient::from_env();
    let pk = client.setup(ELF).expect("setup failed");

    let mut stdin = SP1Stdin::new();
    stdin.write(&TAG_CHECK_42);
    stdin.write(&42u32);

    let t = Instant::now();
    let mut proof = client
        .prove(&pk, stdin)
        .mode(resolve_proof_mode())
        .run()
        .expect("CPU prover failed for check_42");
    info!("check_42 prove: {} s", t.elapsed().as_secs_f64());

    let output: u32 = proof.public_values.read();
    let t = Instant::now();
    client
        .verify(&proof, pk.verifying_key(), None)
        .expect("verify failed");
    info!("check_42 verify: {} s", t.elapsed().as_secs_f64());
    info!("check_42 = {output}");
}

fn run_fib(n: u32) {
    let client = ProverClient::from_env();
    let pk = client.setup(ELF).expect("setup failed");

    let mut stdin = SP1Stdin::new();
    stdin.write(&TAG_FIB);
    stdin.write(&n);

    let t = Instant::now();
    let mut proof = client
        .prove(&pk, stdin)
        .mode(resolve_proof_mode())
        .run()
        .expect("CPU prover failed for fib");
    info!("fib({n}) prove: {} s", t.elapsed().as_secs_f64());

    let output: u128 = proof.public_values.read();
    let t = Instant::now();
    client
        .verify(&proof, pk.verifying_key(), None)
        .expect("verify failed");
    info!("fib({n}) verify: {} s", t.elapsed().as_secs_f64());
    info!("fib({n}) = {output}");
}

fn run_sha512() {
    let client = ProverClient::from_env();
    let pk = client.setup(ELF).expect("setup failed");

    // Same test vector as the binius/jolt adapters: SHA-512("abc"), input
    // packed into a 32-byte buffer to share the layer-2 input width.
    let mut input = [0u8; 32];
    input[..3].copy_from_slice(b"abc");
    let input_len: u32 = 3;

    let expected = {
        use sha2::Digest;
        let mut h = sha2::Sha512::new();
        h.update(&input[..input_len as usize]);
        let d: [u8; 64] = h.finalize().into();
        d
    };

    let mut stdin = SP1Stdin::new();
    stdin.write(&TAG_SHA512);
    stdin.write(&input);
    stdin.write(&input_len);

    let t = Instant::now();
    let proof = client
        .prove(&pk, stdin)
        .mode(resolve_proof_mode())
        .run()
        .expect("CPU prover failed for sha512");
    info!("sha512 prove: {} s", t.elapsed().as_secs_f64());

    let mut got = [0u8; 64];
    proof.public_values.as_slice()[..64]
        .iter()
        .zip(got.iter_mut())
        .for_each(|(s, d)| *d = *s);
    info!(
        "sha512(abc) = {}\n            (expected {})",
        hex::encode(got),
        hex::encode(expected),
    );
    assert_eq!(got, expected, "guest output != reference SHA-512");

    let t = Instant::now();
    client
        .verify(&proof, pk.verifying_key(), None)
        .expect("verify failed");
    info!("sha512 verify: {} s", t.elapsed().as_secs_f64());
}

fn run_hmac() {
    let client = ProverClient::from_env();
    let pk = client.setup(ELF).expect("setup failed");

    // Match the jolt-adapter test vector: key=b"key" (padded to 32),
    // message=b"the quick brown fox jumps over" (padded to 32).
    let mut key = [0u8; 32];
    key[..3].copy_from_slice(b"key");
    let key_len: u32 = 3;
    let mut message = [0u8; 32];
    message[..30].copy_from_slice(b"the quick brown fox jumps over");

    let expected = {
        use hmac::{Hmac, Mac};
        let mut h = Hmac::<sha2::Sha512>::new_from_slice(&key[..key_len as usize]).unwrap();
        h.update(&message);
        let d: [u8; 64] = h.finalize().into_bytes().into();
        d
    };

    let mut stdin = SP1Stdin::new();
    stdin.write(&TAG_HMAC_SHA512);
    stdin.write(&key);
    stdin.write(&key_len);
    stdin.write(&message);

    let t = Instant::now();
    let proof = client
        .prove(&pk, stdin)
        .mode(resolve_proof_mode())
        .run()
        .expect("CPU prover failed for hmac_sha512");
    info!("hmac_sha512 prove: {} s", t.elapsed().as_secs_f64());

    let mut got = [0u8; 64];
    proof.public_values.as_slice()[..64]
        .iter()
        .zip(got.iter_mut())
        .for_each(|(s, d)| *d = *s);
    info!(
        "hmac_sha512 = {}\n              (expected {})",
        hex::encode(got),
        hex::encode(expected),
    );
    assert_eq!(got, expected);

    let t = Instant::now();
    client
        .verify(&proof, pk.verifying_key(), None)
        .expect("verify failed");
    info!("hmac_sha512 verify: {} s", t.elapsed().as_secs_f64());
}

fn run_pbkdf2(iterations: u32) {
    let client = ProverClient::from_env();
    let pk = client.setup(ELF).expect("setup failed");

    // Match the jolt / binius adapters: password = b"password" (padded to 32).
    const TEST_PASSWORD: &[u8] = b"password";
    let mut password = [0u8; 32];
    password[..TEST_PASSWORD.len()].copy_from_slice(TEST_PASSWORD);
    let password_len: u32 = TEST_PASSWORD.len() as u32;

    let mut expected = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(TEST_PASSWORD, b"mnemonic", iterations, &mut expected);

    let mut stdin = SP1Stdin::new();
    stdin.write(&TAG_PBKDF2);
    stdin.write(&password);
    stdin.write(&password_len);
    stdin.write(&iterations);

    let t = Instant::now();
    let proof = client
        .prove(&pk, stdin)
        .mode(resolve_proof_mode())
        .run()
        .expect("CPU prover failed for pbkdf2");
    info!("pbkdf2(c={iterations}) prove: {} s", t.elapsed().as_secs_f64());

    let mut got = [0u8; 64];
    proof.public_values.as_slice()[..64]
        .iter()
        .zip(got.iter_mut())
        .for_each(|(s, d)| *d = *s);
    info!(
        "pbkdf2(c={iterations}) = {}\n                    (expected {})",
        hex::encode(got),
        hex::encode(expected),
    );
    assert_eq!(got, expected);

    let t = Instant::now();
    client
        .verify(&proof, pk.verifying_key(), None)
        .expect("verify failed");
    info!("pbkdf2 verify: {} s", t.elapsed().as_secs_f64());
}

pub fn main() {
    // SP1_PROVER=cpu forces the local CPU prover and skips any auto-detection
    // of a CUDA or network prover. Set here so the binary's behavior is
    // deterministic regardless of the user's shell environment.
    if std::env::var_os("SP1_PROVER").is_none() {
        std::env::set_var("SP1_PROVER", "cpu");
    }
    sp1_sdk::utils::setup_logger();

    info!("SP1 proof mode: {:?}", resolve_proof_mode());

    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("check_42") => run_check_42(),
        Some("fib") => {
            let n: u32 = args.next().and_then(|s| s.parse().ok()).unwrap_or(50);
            run_fib(n);
        }
        Some("sha512") => run_sha512(),
        Some("hmac") => run_hmac(),
        Some("pbkdf2") => {
            let c: u32 = args.next().and_then(|s| s.parse().ok()).unwrap_or(1);
            run_pbkdf2(c);
        }
        _ => {
            eprintln!(
                "usage: sp1-adapter (check_42 | fib <n> | sha512 | hmac | pbkdf2 <iter>)"
            );
            std::process::exit(1);
        }
    }
}
