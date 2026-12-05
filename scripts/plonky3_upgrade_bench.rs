//! Shared, ignored benchmark entry points for Plonky3 0.5.2 and 0.8.0.
use std::{env, fs, time::Instant};

use crate::{make_config, Cfg, Val};

// Upstream 0.8 makes proving fallible; retain each version's native prover/RNG.
trait CheckedProof {
    fn checked(self) -> p3_uni_stark::Proof<Cfg>;
}
impl CheckedProof for p3_uni_stark::Proof<Cfg> {
    fn checked(self) -> p3_uni_stark::Proof<Cfg> {
        self
    }
}
impl<E: std::fmt::Debug> CheckedProof for Result<p3_uni_stark::Proof<Cfg>, E> {
    fn checked(self) -> p3_uni_stark::Proof<Cfg> {
        self.expect("proving failed")
    }
}

fn number(name: &str, default: usize) -> usize {
    let n = env::var(name)
        .map(|s| s.parse().expect("positive integer"))
        .unwrap_or(default);
    assert!(n > 0);
    n
}
fn path() -> String {
    env::var("SHORSTOP_PROOF_PATH").expect("SHORSTOP_PROOF_PATH required")
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn save(bytes: &[u8], start: Instant) {
    println!("api_seconds={:.9}", start.elapsed().as_secs_f64());
    println!("api_scope=setup+witness+proof+serialization");
    println!("artifact_bytes={}", bytes.len());
    fs::write(path(), bytes).expect("write artifact");
}

#[test]
#[ignore]
fn sha512_prove() {
    let start = Instant::now();
    let n = number("SHORSTOP_SHA_COMPRESSIONS", 256);
    let state = std::array::from_fn(|i| 0x6a09e667f3bcc908u64.wrapping_add(i as u64));
    let block = std::array::from_fn(|i| 0x0123456789abcdefu64.wrapping_mul(i as u64 + 1));
    let inputs = vec![(state, block); n];
    let trace = crate::sha512_air::generation::generate_trace::<Val>(&inputs);
    let config = make_config();
    let proof = p3_uni_stark::prove(
        &config,
        &crate::sha512_air::air::Sha512Air::default(),
        trace,
        &[],
    )
    .checked();
    let bytes = postcard::to_allocvec(&proof).expect("serialize proof");
    save(&bytes, start);
}

#[test]
#[ignore]
fn sha512_verify() {
    let bytes = fs::read(path()).expect("read artifact");
    let start = Instant::now();
    let proof: p3_uni_stark::Proof<Cfg> = postcard::from_bytes(&bytes).expect("decode proof");
    let config = make_config();
    p3_uni_stark::verify(
        &config,
        &crate::sha512_air::air::Sha512Air::default(),
        &proof,
        &[],
    )
    .expect("verify proof");
    println!("api_seconds={:.9}", start.elapsed().as_secs_f64());
    println!("api_scope=deserialization+setup+verification");
    println!("verification_accepted=true");
    println!("artifact_bytes={}", bytes.len());
}

#[test]
#[ignore]
fn pipeline_prove() {
    let start = Instant::now();
    let mnemonic = b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let iterations = number("SHORSTOP_ITERATIONS", 2048);
    let bytes = if iterations == 2048 {
        crate::bip39_to_solana::prove(mnemonic, &[0; 32], &[0; 32], 0, 0)
    } else {
        crate::bip39_to_solana::prove_with_iterations(
            mnemonic, &[0; 32], &[0; 32], 0, 0, iterations,
        )
    }
    .expect("prove pipeline");
    save(&bytes, start);
}

#[test]
#[ignore]
fn pipeline_verify() {
    let bytes = fs::read(path()).expect("read artifact");
    let start = Instant::now();
    let iterations = number("SHORSTOP_ITERATIONS", 2048);
    let verified = if iterations == 2048 {
        crate::bip39_to_solana::verify(&bytes)
    } else {
        crate::bip39_to_solana::verify_with_iterations(&bytes, iterations)
    };
    let (address, destination, blockhash) = verified.expect("verify pipeline");
    let seconds = start.elapsed().as_secs_f64();
    assert_eq!(destination, [0; 32]);
    assert_eq!(blockhash, [0; 32]);
    let address_hex = hex(&address);
    if let Ok(expected) = env::var("SHORSTOP_EXPECTED_ADDRESS_HEX") {
        assert_eq!(address_hex, expected.to_ascii_lowercase());
        println!("independent_address_checked=true");
    } else {
        println!("independent_address_checked=false");
    }
    println!("address_hex={address_hex}");
    println!("verification_accepted=true");
    println!("api_seconds={seconds:.9}");
    println!("api_scope=deserialization+setup+verification");
    println!("artifact_bytes={}", bytes.len());
}
