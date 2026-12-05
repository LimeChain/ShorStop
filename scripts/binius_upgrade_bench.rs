//! Ignored benchmark entrypoints, included by binius-adapter's test-only module.
use std::{env, fs, fs::OpenOptions, io::Write, path::PathBuf, time::Instant};

const MNEMONIC: &[u8] = b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const DESTINATION: [u8; 32] = [2; 32];
const BLOCKHASH: [u8; 32] = [3; 32];

fn iterations() -> usize {
    let c = env::var("SHORSTOP_ITERATIONS").unwrap().parse().unwrap();
    assert!((1..=2048).contains(&c));
    c
}
fn path() -> PathBuf {
    env::var_os("SHORSTOP_PROOF_PATH").unwrap().into()
}
fn expected<const N: usize>(name: &str) -> [u8; N] {
    let text = env::var(name).unwrap();
    assert_eq!(text.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}
fn save(proof: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path())
        .unwrap();
    file.write_all(proof).unwrap();
    file.sync_all().unwrap();
    println!("artifact_bytes={}", proof.len());
}
fn elapsed(start: Instant, scope: &str) {
    println!("api_seconds={:.9}", start.elapsed().as_secs_f64());
    println!("api_scope={scope}");
}

#[test]
#[ignore = "bounded driver only; public-seed PBKDF2 primitive"]
fn pbkdf2_prove() {
    let c = iterations();
    let start = Instant::now();
    let proof = crate::pbkdf2::prove_pbkdf2(MNEMONIC, c).unwrap();
    elapsed(
        start,
        "pbkdf2_prove_including_circuit_setup_witness_transcript",
    );
    save(&proof);
    println!("independent_expected_checked=false");
}

#[test]
#[ignore = "bounded driver only; public-seed PBKDF2 primitive"]
fn pbkdf2_verify() {
    let c = iterations();
    let proof = fs::read(path()).unwrap();
    let seed = expected::<64>("SHORSTOP_EXPECTED_SEED_HEX");
    let start = Instant::now();
    let accepted = crate::pbkdf2::verify_pbkdf2(&proof, c, &seed).unwrap();
    elapsed(start, "pbkdf2_verify_including_circuit_setup_transcript");
    println!("artifact_bytes={}", proof.len());
    println!("verification_accepted={accepted}");
    assert!(accepted);
    println!("independent_expected_checked=true");
}

#[test]
#[ignore = "bounded driver only; composed Ethereum statement"]
fn ethereum_prove() {
    let c = iterations();
    let start = Instant::now();
    let proof = if c == 2048 {
        crate::ethereum::prove(MNEMONIC, &DESTINATION, &BLOCKHASH, 0, 0, 0)
    } else {
        crate::ethereum::prove_with_iterations(MNEMONIC, &DESTINATION, &BLOCKHASH, 0, 0, 0, c)
    }
    .unwrap();
    elapsed(
        start,
        "ethereum_prove_including_derivation_circuit_setup_witness_transcript_envelope",
    );
    save(&proof);
    println!("independent_expected_checked=false");
}

#[test]
#[ignore = "bounded driver only; composed Ethereum statement"]
fn ethereum_verify() {
    let c = iterations();
    let proof = fs::read(path()).unwrap();
    let address = expected::<20>("SHORSTOP_EXPECTED_ADDRESS_HEX");
    let start = Instant::now();
    let result = if c == 2048 {
        crate::ethereum::verify(&proof)
    } else {
        crate::ethereum::verify_with_iterations(&proof, c)
    };
    elapsed(
        start,
        "ethereum_verify_including_envelope_circuit_setup_transcript",
    );
    println!("artifact_bytes={}", proof.len());
    println!("verification_accepted={}", result.is_ok());
    assert_eq!(result.unwrap(), (address, DESTINATION, BLOCKHASH));
    println!("independent_expected_checked=true");
}
