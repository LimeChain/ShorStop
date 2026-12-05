//! Separate-process benchmark entry points for the three distinct recovery statements.
use std::{env, fs, time::Instant};

use crate::recovery_profiles::{self, RecoveryPath, RecoveryProfile};

#[path = "recovery_proof_inspection.rs"]
mod proof_inspection;

fn profile() -> String {
    let profile =
        env::var("SHORSTOP_RECOVERY_PROFILE").expect("SHORSTOP_RECOVERY_PROFILE required");
    assert!(matches!(
        profile.as_str(),
        "full" | "slip10-seed" | "ed25519-seed" | "ed25519-seed-compact"
    ));
    profile
}

fn decode<const N: usize>(name: &str) -> [u8; N] {
    let input = env::var(name).unwrap_or_else(|_| panic!("{name} required"));
    assert_eq!(
        input.len(),
        N * 2,
        "{name} must contain exactly {} hex digits",
        N * 2
    );
    let mut output = [0; N];
    for (out, digits) in output.iter_mut().zip(input.as_bytes().chunks_exact(2)) {
        let digit = |b: u8| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("{name} contains a non-hex digit"),
        };
        *out = digit(digits[0]) * 16 + digit(digits[1]);
    }
    output
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
#[ignore = "native benchmark; run serially under resource limits"]
fn prove() {
    let profile = profile();
    let output = env::var("SHORSTOP_PROOF_PATH").expect("SHORSTOP_PROOF_PATH required");
    let seed64 = (profile == "slip10-seed").then(|| decode::<64>("SHORSTOP_SEED64_HEX"));
    let seed32 = matches!(profile.as_str(), "ed25519-seed" | "ed25519-seed-compact")
        .then(|| decode::<32>("SHORSTOP_ED25519_SEED_HEX"));
    let mnemonic = b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let destination = [0; 32];
    let blockhash = [0; 32];
    let start = Instant::now();
    let bytes = match profile.as_str() {
        "full" => crate::bip39_to_solana::prove(mnemonic, &destination, &blockhash, 0, 0),
        "slip10-seed" => recovery_profiles::prove_slip10_seed(
            seed64.as_ref().unwrap(),
            &destination,
            &blockhash,
            0,
            0,
        ),
        "ed25519-seed" => recovery_profiles::prove_ed25519_seed(
            seed32.as_ref().unwrap(),
            &destination,
            &blockhash,
        ),
        "ed25519-seed-compact" => recovery_profiles::prove_ed25519_seed_compact(
            seed32.as_ref().unwrap(),
            &destination,
            &blockhash,
        ),
        _ => unreachable!(),
    }
    .expect("prove recovery statement");
    let seconds = start.elapsed().as_secs_f64();
    println!("api_seconds={seconds:.9}");
    println!("api_scope=setup+witness+proof+serialization");
    println!("recovery_profile={profile}");
    println!("artifact_bytes={}", bytes.len());
    fs::write(output, bytes).expect("write artifact");
}

#[test]
#[ignore = "native benchmark; run in a fresh process under resource limits"]
fn verify() {
    let profile = profile();
    let input = env::var("SHORSTOP_PROOF_PATH").expect("SHORSTOP_PROOF_PATH required");
    let bytes = fs::read(input).expect("read artifact");
    let expected = decode::<32>("SHORSTOP_EXPECTED_ADDRESS_HEX");
    let start = Instant::now();
    match profile.as_str() {
        "full" => {
            let verified = crate::bip39_to_solana::verify(&bytes).expect("verify full profile");
            let seconds = start.elapsed().as_secs_f64();
            // Production verify returns only context; inspect its authenticated path separately.
            let statement: FullStatement =
                postcard::from_bytes(&bytes).expect("decode full statement");
            assert_eq!(statement.num_iterations, 2048);
            assert_eq!((statement.account_index, statement.change_index), (0, 0));
            report(
                seconds,
                &profile,
                bytes.len(),
                verified.0,
                verified.1,
                verified.2,
                expected,
            );
            return;
        }
        "slip10-seed" | "ed25519-seed" | "ed25519-seed-compact" => {
            let verified = if profile == "slip10-seed" {
                recovery_profiles::verify_slip10_seed(&bytes)
            } else if profile == "ed25519-seed-compact" {
                recovery_profiles::verify_ed25519_seed_compact(&bytes)
            } else {
                recovery_profiles::verify_ed25519_seed(&bytes)
            }
            .expect("verify seed profile");
            // Capture API time before checking the independent expected statement.
            let seconds = start.elapsed().as_secs_f64();
            if profile == "slip10-seed" {
                assert_eq!(verified.profile, RecoveryProfile::Slip10Seed);
                assert_eq!(
                    verified.path,
                    Some(RecoveryPath {
                        account: 0,
                        change: 0
                    })
                );
            } else {
                assert_eq!(verified.profile, selected_seed_profile(&profile));
                assert_eq!(verified.path, None);
            }
            report(
                seconds,
                &profile,
                bytes.len(),
                verified.address,
                verified.destination,
                verified.blockhash,
                expected,
            );
            return;
        }
        _ => unreachable!(),
    }
}

fn selected_seed_profile(profile: &str) -> RecoveryProfile {
    match profile {
        "slip10-seed" => RecoveryProfile::Slip10Seed,
        "ed25519-seed" => RecoveryProfile::Ed25519Seed,
        "ed25519-seed-compact" => RecoveryProfile::Ed25519SeedCompact,
        _ => panic!("proof diagnostics require a seed profile"),
    }
}

#[test]
#[ignore = "native proof diagnostics; run in a separate fresh process under resource limits"]
fn inspect() {
    let profile = profile();
    let required = selected_seed_profile(&profile);
    let input = env::var("SHORSTOP_PROOF_PATH").expect("SHORSTOP_PROOF_PATH required");
    let bytes = fs::read(input).expect("read artifact");
    let expected = decode::<32>("SHORSTOP_EXPECTED_ADDRESS_HEX");
    let repeats = env::var("SHORSTOP_CACHED_VERIFY_REPEATS")
        .map(|value| value.parse::<usize>().expect("invalid cached repeat count"))
        .unwrap_or(0);
    let verified = proof_inspection::inspect(&bytes, required, repeats);
    assert_eq!(verified.profile, required);
    assert_eq!(
        verified.address, expected,
        "independent expected address mismatch"
    );
    assert_eq!(verified.destination, [0; 32]);
    assert_eq!(verified.blockhash, [0; 32]);
    assert_eq!(
        verified.path,
        (required == RecoveryProfile::Slip10Seed).then_some(RecoveryPath {
            account: 0,
            change: 0
        })
    );
    println!("recovery_profile={profile}");
    println!("artifact_bytes={}", bytes.len());
    println!("address_hex={}", hex(&verified.address));
    println!("independent_address_checked=true");
    println!("verification_accepted=true");
}

fn report(
    seconds: f64,
    profile: &str,
    size: usize,
    address: [u8; 32],
    destination: [u8; 32],
    blockhash: [u8; 32],
    expected: [u8; 32],
) {
    assert_eq!(address, expected, "independent expected address mismatch");
    assert_eq!(destination, [0; 32]);
    assert_eq!(blockhash, [0; 32]);
    println!("api_seconds={seconds:.9}");
    println!("api_scope=deserialization+setup+verification");
    println!("recovery_profile={profile}");
    println!("artifact_bytes={size}");
    println!("address_hex={}", hex(&address));
    println!("independent_address_checked=true");
    println!("verification_accepted=true");
}

// Wire mirror for the authenticated production header, without exposing library internals.
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct FullStatement {
    magic: [u8; 8],
    artifact_version: u32,
    proof_engine_version: u32,
    num_iterations: u32,
    account_index: u32,
    change_index: u32,
    address: [u8; 32],
    pq_destination: [u8; 32],
    recent_blockhash: [u8; 32],
    proof_bytes: Vec<u8>,
}
