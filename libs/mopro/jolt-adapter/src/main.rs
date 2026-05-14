//! Jolt adapter — host driver for the BIP-39 recovery layers defined in
//! `guest/src/lib.rs`. One subcommand per layer, mirroring the
//! `binius-adapter` test surface so each stage's prove/verify time and peak
//! RSS can be measured side-by-side under `/usr/bin/time -l`.
//!
//!   target/release/jolt-adapter check_42
//!   target/release/jolt-adapter fib <n>
//!   target/release/jolt-adapter sha512
//!   target/release/jolt-adapter keccak
//!   target/release/jolt-adapter hmac
//!   target/release/jolt-adapter pbkdf2 <iterations>
//!   target/release/jolt-adapter bip32
//!   target/release/jolt-adapter eth_address
//!   target/release/jolt-adapter mnemonic_to_address
//!
//! Run with `cargo run --release -- <args>`. First execution will compile
//! the guest crate to RISC-V via the `jolt` CLI (must be on PATH; see
//! top-level README).

use std::time::Instant;
use tracing::info;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const TARGET_DIR: &str = "/tmp/jolt-guest-targets";
const TEST_PASSWORD: &[u8] = b"password";

// ── L0 ──────────────────────────────────────────────────────────────────────

fn run_check_42() {
    let mut program = guest::compile_check_42(TARGET_DIR);
    let shared = guest::preprocess_shared_check_42(&mut program).unwrap();
    let prover_pp = guest::preprocess_prover_check_42(shared.clone());
    let verifier_setup = prover_pp.generators.to_verifier_setup();
    let blindfold = prover_pp.blindfold_setup();
    let verifier_pp = guest::preprocess_verifier_check_42(shared, verifier_setup, Some(blindfold));
    let prove = guest::build_prover_check_42(program, prover_pp);
    let verify = guest::build_verifier_check_42(verifier_pp);

    let t = Instant::now();
    let (output, proof, io) = prove(42);
    info!("check_42 prove: {} s", t.elapsed().as_secs_f64());
    let valid = verify(42, output, io.panic, proof);
    info!("check_42 = {output}, valid = {valid}");
}

fn run_fib(n: u32) {
    let mut program = guest::compile_fib(TARGET_DIR);
    let shared = guest::preprocess_shared_fib(&mut program).unwrap();
    let prover_pp = guest::preprocess_prover_fib(shared.clone());
    let verifier_setup = prover_pp.generators.to_verifier_setup();
    let blindfold = prover_pp.blindfold_setup();
    let verifier_pp = guest::preprocess_verifier_fib(shared, verifier_setup, Some(blindfold));
    let prove = guest::build_prover_fib(program, prover_pp);
    let verify = guest::build_verifier_fib(verifier_pp);

    let t = Instant::now();
    let (output, proof, io) = prove(n);
    info!("fib({n}) prove: {} s", t.elapsed().as_secs_f64());
    let valid = verify(n, output, io.panic, proof);
    info!("fib({n}) = {output}, valid = {valid}");
}

// ── L1 SHA-512 ─────────────────────────────────────────────────────────────

fn run_sha512() {
    let mut program = guest::compile_sha512(TARGET_DIR);
    let shared = guest::preprocess_shared_sha512(&mut program).unwrap();
    let prover_pp = guest::preprocess_prover_sha512(shared.clone());
    let verifier_setup = prover_pp.generators.to_verifier_setup();
    let blindfold = prover_pp.blindfold_setup();
    let verifier_pp = guest::preprocess_verifier_sha512(shared, verifier_setup, Some(blindfold));
    let prove = guest::build_prover_sha512(program, prover_pp);
    let verify = guest::build_verifier_sha512(verifier_pp);

    let mut input = [0u8; 32];
    input[..3].copy_from_slice(b"abc");
    let len = 3u32;

    // Reference (out-of-circuit) for sanity check.
    let expected = {
        use sha2::Digest;
        let mut h = sha2::Sha512::new();
        h.update(&input[..len as usize]);
        let d: [u8; 64] = h.finalize().into();
        d
    };

    let t = Instant::now();
    let (output, proof, io) = prove(input, len);
    info!("sha512 prove: {} s", t.elapsed().as_secs_f64());

    let mut got = [0u8; 64];
    got[..32].copy_from_slice(&output.0);
    got[32..].copy_from_slice(&output.1);
    info!(
        "sha512(abc) = {}\n            (expected {})",
        hex::encode(got),
        hex::encode(expected),
    );
    assert_eq!(got, expected, "guest output != reference SHA-512");

    let valid = verify(input, len, output, io.panic, proof);
    info!("sha512 valid = {valid}");
}

// ── L1.5 Keccak ────────────────────────────────────────────────────────────

fn run_keccak() {
    let mut program = guest::compile_keccak(TARGET_DIR);
    let shared = guest::preprocess_shared_keccak(&mut program).unwrap();
    let prover_pp = guest::preprocess_prover_keccak(shared.clone());
    let verifier_setup = prover_pp.generators.to_verifier_setup();
    let blindfold = prover_pp.blindfold_setup();
    let verifier_pp = guest::preprocess_verifier_keccak(shared, verifier_setup, Some(blindfold));
    let prove = guest::build_prover_keccak(program, prover_pp);
    let verify = guest::build_verifier_keccak(verifier_pp);

    let input: [u8; 32] = [0xab; 32];
    let t = Instant::now();
    let (output, proof, io) = prove(input);
    info!("keccak prove: {} s", t.elapsed().as_secs_f64());
    let valid = verify(input, output, io.panic, proof);
    info!("keccak = {}, valid = {valid}", hex::encode(output));
}

// ── L2 HMAC-SHA512 ─────────────────────────────────────────────────────────

fn run_hmac() {
    let mut program = guest::compile_hmac_sha512(TARGET_DIR);
    let shared = guest::preprocess_shared_hmac_sha512(&mut program).unwrap();
    let prover_pp = guest::preprocess_prover_hmac_sha512(shared.clone());
    let verifier_setup = prover_pp.generators.to_verifier_setup();
    let blindfold = prover_pp.blindfold_setup();
    let verifier_pp =
        guest::preprocess_verifier_hmac_sha512(shared, verifier_setup, Some(blindfold));
    let prove = guest::build_prover_hmac_sha512(program, prover_pp);
    let verify = guest::build_verifier_hmac_sha512(verifier_pp);

    let mut key = [0u8; 32];
    key[..3].copy_from_slice(b"key");
    let key_len = 3u32;
    let mut message = [0u8; 32];
    message[..30].copy_from_slice(b"the quick brown fox jumps over");

    let expected = {
        use hmac::{Hmac, Mac};
        let mut h = Hmac::<sha2::Sha512>::new_from_slice(&key[..key_len as usize]).unwrap();
        h.update(&message);
        let d: [u8; 64] = h.finalize().into_bytes().into();
        d
    };

    let t = Instant::now();
    let (output, proof, io) = prove(key, key_len, message);
    info!("hmac_sha512 prove: {} s", t.elapsed().as_secs_f64());

    let mut got = [0u8; 64];
    got[..32].copy_from_slice(&output.0);
    got[32..].copy_from_slice(&output.1);
    info!(
        "hmac_sha512 = {}\n              (expected {})",
        hex::encode(got),
        hex::encode(expected),
    );
    assert_eq!(got, expected);

    let valid = verify(key, key_len, message, output, io.panic, proof);
    info!("hmac_sha512 valid = {valid}");
}

// ── L3 PBKDF2 ──────────────────────────────────────────────────────────────

fn run_pbkdf2(iterations: u32) {
    let mut program = guest::compile_pbkdf2(TARGET_DIR);
    let shared = guest::preprocess_shared_pbkdf2(&mut program).unwrap();
    let prover_pp = guest::preprocess_prover_pbkdf2(shared.clone());
    let verifier_setup = prover_pp.generators.to_verifier_setup();
    let blindfold = prover_pp.blindfold_setup();
    let verifier_pp = guest::preprocess_verifier_pbkdf2(shared, verifier_setup, Some(blindfold));
    let prove = guest::build_prover_pbkdf2(program, prover_pp);
    let verify = guest::build_verifier_pbkdf2(verifier_pp);

    let mut password = [0u8; 32];
    password[..TEST_PASSWORD.len()].copy_from_slice(TEST_PASSWORD);
    let password_len = TEST_PASSWORD.len() as u32;

    let mut expected = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(TEST_PASSWORD, b"mnemonic", iterations, &mut expected);

    let t = Instant::now();
    let (output, proof, io) = prove(password, password_len, iterations);
    info!("pbkdf2(c={iterations}) prove: {} s", t.elapsed().as_secs_f64());

    let mut got = [0u8; 64];
    got[..32].copy_from_slice(&output.0);
    got[32..].copy_from_slice(&output.1);
    info!(
        "pbkdf2(c={iterations}) = {}\n                    (expected {})",
        hex::encode(got),
        hex::encode(expected),
    );
    assert_eq!(got, expected);

    let valid = verify(password, password_len, iterations, output, io.panic, proof);
    info!("pbkdf2 valid = {valid}");
}

// ── L4 BIP-32 ──────────────────────────────────────────────────────────────

fn run_bip32() {
    let mut program = guest::compile_bip32(TARGET_DIR);
    let shared = guest::preprocess_shared_bip32(&mut program).unwrap();
    let prover_pp = guest::preprocess_prover_bip32(shared.clone());
    let verifier_setup = prover_pp.generators.to_verifier_setup();
    let blindfold = prover_pp.blindfold_setup();
    let verifier_pp = guest::preprocess_verifier_bip32(shared, verifier_setup, Some(blindfold));
    let prove = guest::build_prover_bip32(program, prover_pp);
    let verify = guest::build_verifier_bip32(verifier_pp);

    // Reference seed = PBKDF2("password", "mnemonic", 2048) — same vector the
    // Binius adapter uses in tests.
    let mut seed = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(TEST_PASSWORD, b"mnemonic", 2048, &mut seed);
    let mut seed_lo = [0u8; 32];
    let mut seed_hi = [0u8; 32];
    seed_lo.copy_from_slice(&seed[..32]);
    seed_hi.copy_from_slice(&seed[32..]);
    let coin_type = 0x8000_003Cu32; // m/44'/60'/0' — Ethereum

    let expected = reference_bip32_eth(&seed, coin_type);

    let t = Instant::now();
    let (output, proof, io) = prove(seed_lo, seed_hi, coin_type);
    info!("bip32 prove: {} s", t.elapsed().as_secs_f64());

    info!(
        "bip32 privkey = {}\n             (expected {})",
        hex::encode(output),
        hex::encode(expected),
    );
    assert_eq!(output, expected);

    let valid = verify(seed_lo, seed_hi, coin_type, output, io.panic, proof);
    info!("bip32 valid = {valid}");
}

// ── L5 + L6 ETH address ────────────────────────────────────────────────────

fn run_eth_address() {
    let mut program = guest::compile_eth_address(TARGET_DIR);
    let shared = guest::preprocess_shared_eth_address(&mut program).unwrap();
    let prover_pp = guest::preprocess_prover_eth_address(shared.clone());
    let verifier_setup = prover_pp.generators.to_verifier_setup();
    let blindfold = prover_pp.blindfold_setup();
    let verifier_pp =
        guest::preprocess_verifier_eth_address(shared, verifier_setup, Some(blindfold));
    let prove = guest::build_prover_eth_address(program, prover_pp);
    let verify = guest::build_verifier_eth_address(verifier_pp);

    // privkey = BIP-32 child of the ("password","mnemonic",2048) reference seed.
    let mut seed = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(TEST_PASSWORD, b"mnemonic", 2048, &mut seed);
    let privkey = reference_bip32_eth(&seed, 0x8000_003C);

    let expected = reference_eth_address(&privkey);

    let t = Instant::now();
    let (output, proof, io) = prove(privkey);
    info!("eth_address prove: {} s", t.elapsed().as_secs_f64());

    info!(
        "eth_address = 0x{}\n              (expected 0x{})",
        hex::encode(output),
        hex::encode(expected),
    );
    assert_eq!(output, expected);

    let valid = verify(privkey, output, io.panic, proof);
    info!("eth_address valid = {valid}");
}

// ── L7 mnemonic → ETH address ──────────────────────────────────────────────

fn run_mnemonic_to_address() {
    let mut program = guest::compile_mnemonic_to_address(TARGET_DIR);
    let shared = guest::preprocess_shared_mnemonic_to_address(&mut program).unwrap();
    let prover_pp = guest::preprocess_prover_mnemonic_to_address(shared.clone());
    let verifier_setup = prover_pp.generators.to_verifier_setup();
    let blindfold = prover_pp.blindfold_setup();
    let verifier_pp =
        guest::preprocess_verifier_mnemonic_to_address(shared, verifier_setup, Some(blindfold));
    let prove = guest::build_prover_mnemonic_to_address(program, prover_pp);
    let verify = guest::build_verifier_mnemonic_to_address(verifier_pp);

    let mut password = [0u8; 32];
    password[..TEST_PASSWORD.len()].copy_from_slice(TEST_PASSWORD);
    let password_len = TEST_PASSWORD.len() as u32;

    let mut seed = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(TEST_PASSWORD, b"mnemonic", 2048, &mut seed);
    let privkey = reference_bip32_eth(&seed, 0x8000_003C);
    let expected = reference_eth_address(&privkey);

    let t = Instant::now();
    let (output, proof, io) = prove(password, password_len);
    info!(
        "mnemonic_to_address prove: {} s",
        t.elapsed().as_secs_f64()
    );

    info!(
        "address = 0x{}\n          (expected 0x{})",
        hex::encode(output),
        hex::encode(expected),
    );
    assert_eq!(output, expected);

    let valid = verify(password, password_len, output, io.panic, proof);
    info!("mnemonic_to_address valid = {valid}");
}

// ── reference helpers ──────────────────────────────────────────────────────

fn hmac_sha512_ref(key: &[u8], msg: &[u8]) -> [u8; 64] {
    use hmac::{Hmac, Mac};
    let mut h = Hmac::<sha2::Sha512>::new_from_slice(key).unwrap();
    h.update(msg);
    h.finalize().into_bytes().into()
}

/// Reference BIP-32 m/44'/`coin_type`'/0' from a 64-byte seed.
fn reference_bip32_eth(seed: &[u8; 64], coin_type: u32) -> [u8; 32] {
    let n = secp256k1_n();
    let master = hmac_sha512_ref(b"Bitcoin seed", seed);
    let mut privkey = [0u8; 32];
    privkey.copy_from_slice(&master[..32]);
    let mut chaincode = [0u8; 32];
    chaincode.copy_from_slice(&master[32..]);

    for &index in &[0x8000_002Cu32, coin_type, 0x8000_0000u32] {
        let mut msg = [0u8; 37];
        msg[0] = 0x00;
        msg[1..33].copy_from_slice(&privkey);
        msg[33..37].copy_from_slice(&index.to_be_bytes());
        let h = hmac_sha512_ref(&chaincode, &msg);

        let il = num_bigint::BigUint::from_bytes_be(&h[..32]);
        let parent = num_bigint::BigUint::from_bytes_be(&privkey);
        let child = (il + parent) % &n;
        let bytes = child.to_bytes_be();
        privkey = [0u8; 32];
        let pad = 32 - bytes.len();
        privkey[pad..].copy_from_slice(&bytes);

        chaincode.copy_from_slice(&h[32..]);
    }
    privkey
}

fn secp256k1_n() -> num_bigint::BigUint {
    // secp256k1 group order (n).
    num_bigint::BigUint::from_bytes_be(&[
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36,
        0x41, 0x41,
    ])
}

fn reference_eth_address(privkey_be: &[u8; 32]) -> [u8; 20] {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use sha3::Digest;
    let secret = k256::SecretKey::from_bytes(privkey_be.into()).expect("valid privkey");
    let pubkey: [u8; 64] = secret.public_key().to_encoded_point(false).as_bytes()[1..]
        .try_into()
        .unwrap();
    let hash: [u8; 32] = sha3::Keccak256::digest(pubkey).into();
    hash[12..32].try_into().unwrap()
}

pub fn main() {
    tracing_subscriber::fmt::init();

    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("check_42") => run_check_42(),
        Some("fib") => {
            let n: u32 = args.next().and_then(|s| s.parse().ok()).unwrap_or(50);
            run_fib(n);
        }
        Some("sha512") => run_sha512(),
        Some("keccak") => run_keccak(),
        Some("hmac") => run_hmac(),
        Some("pbkdf2") => {
            let c: u32 = args.next().and_then(|s| s.parse().ok()).unwrap_or(1);
            run_pbkdf2(c);
        }
        Some("bip32") => run_bip32(),
        Some("eth_address") => run_eth_address(),
        Some("mnemonic_to_address") => run_mnemonic_to_address(),
        _ => {
            eprintln!(
                "usage: jolt-adapter (check_42 | fib <n> | sha512 | keccak | hmac \
                 | pbkdf2 <iter> | bip32 | eth_address | mnemonic_to_address)"
            );
            std::process::exit(1);
        }
    }
}
