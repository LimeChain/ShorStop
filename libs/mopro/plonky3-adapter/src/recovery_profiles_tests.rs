//! Public synthetic fixtures and adversarial statement/boundary checks.
use crate::corrected_fixture_data::{Fixture, FIXTURES};
use crate::recovery_profiles::*;
use sha2::{Digest, Sha512};

const DESTINATION: [u8; 32] = [17; 32];
const BLOCKHASH: [u8; 32] = [34; 32];

fn fixture() -> &'static Fixture {
    FIXTURES
        .iter()
        .find(|f| f.c == 2048 && f.account == 0 && f.change == 0)
        .unwrap()
}

fn empty_artifact(tag: u32) -> RecoveryArtifact {
    RecoveryArtifact {
        magic: *b"SHORRCP1",
        format_version: 1,
        engine_profile: 801,
        profile_tag: tag,
        path: (tag == 10).then_some(RecoveryPath {
            account: 0,
            change: 0,
        }),
        address: fixture().address,
        destination: DESTINATION,
        blockhash: BLOCKHASH,
        proof_bytes: vec![],
    }
}

fn encode(artifact: &RecoveryArtifact) -> Vec<u8> {
    postcard::to_allocvec(artifact).unwrap()
}

fn reject_both(bytes: &[u8]) {
    assert!(verify_slip10_seed(bytes).is_err());
    assert!(verify_ed25519_seed(bytes).is_err());
    assert!(verify_ed25519_seed_compact(bytes).is_err());
}

#[test]
fn malformed_artifacts_and_headers_are_rejected() {
    for bytes in [&[][..], &[0][..], b"SHORRCP1".as_slice()] {
        reject_both(bytes);
    }
    for tag in [10, 11, 12] {
        for mutation in 0..10 {
            let mut artifact = empty_artifact(tag);
            match mutation {
                0 => artifact.magic[0] ^= 1,
                1 => artifact.format_version = 2,
                2 => artifact.engine_profile = 800,
                3 => artifact.profile_tag = 99,
                4 => {
                    artifact.path = if tag == 10 {
                        None
                    } else {
                        Some(RecoveryPath {
                            account: 0,
                            change: 0,
                        })
                    }
                }
                5 => {
                    artifact.path = Some(RecoveryPath {
                        account: 1 << 31,
                        change: 0,
                    })
                }
                6 => {
                    artifact.path = Some(RecoveryPath {
                        account: 0,
                        change: u32::MAX,
                    })
                }
                7 => artifact.address = [255; 32],
                8 => artifact.proof_bytes = vec![255],
                _ => {} // Valid public metadata with an absent native proof also fails.
            }
            let bytes = encode(&artifact);
            reject_both(&bytes);
            if mutation <= 6 {
                let error = if tag == 10 {
                    verify_slip10_seed(&bytes)
                } else if tag == 11 {
                    verify_ed25519_seed(&bytes)
                } else {
                    verify_ed25519_seed_compact(&bytes)
                }
                .unwrap_err()
                .to_string();
                let expected = if tag == 10 && mutation >= 5 {
                    "path indices"
                } else {
                    "header"
                };
                assert!(
                    error.contains(expected),
                    "expected metadata rejection before native decoding: {error}"
                );
            }
        }
        let mut trailing = encode(&empty_artifact(tag));
        trailing.push(0);
        reject_both(&trailing);
        assert!(crate::bip39_to_solana::verify(&encode(&empty_artifact(tag))).is_err());
    }
}

#[test]
fn invalid_raw_paths_fail_before_proving() {
    for (account, change) in [(1 << 31, 0), (0, 1 << 31), (u32::MAX, u32::MAX)] {
        assert!(matches!(
            prove_slip10_seed(&[0; 64], &DESTINATION, &BLOCKHASH, account, change),
            Err(crate::Plonky3Error::Input(_))
        ));
    }
}

#[test]
fn artifact_schema_contains_only_public_statement_and_native_proof() {
    // This independent wire schema excludes private witness and preprocessing fields.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct PublicSchema {
        magic: [u8; 8],
        format_version: u32,
        engine_profile: u32,
        profile_tag: u32,
        path: Option<RecoveryPath>,
        address: [u8; 32],
        destination: [u8; 32],
        blockhash: [u8; 32],
        proof_bytes: Vec<u8>,
    }
    for tag in [10, 11, 12] {
        let bytes = encode(&empty_artifact(tag));
        let (schema, tail): (PublicSchema, _) = postcard::take_from_bytes(&bytes).unwrap();
        assert!(tail.is_empty());
        assert_eq!(postcard::to_allocvec(&schema).unwrap(), bytes);
        assert_eq!(schema.magic, *b"SHORRCP1");
        assert_eq!(
            (
                schema.format_version,
                schema.engine_profile,
                schema.profile_tag
            ),
            (1, 801, tag)
        );
    }
}

#[test]
#[ignore = "native proofs; run serially under resource limits"]
fn slip10_seed_matches_independent_default_and_nondefault_path_fixtures() {
    for f in FIXTURES.iter().filter(|f| f.c == 2048) {
        let bytes =
            prove_slip10_seed(&f.seed, &DESTINATION, &BLOCKHASH, f.account, f.change).unwrap();
        let verified = verify_slip10_seed(&bytes).unwrap();
        assert_eq!(verified.address, f.address);
        assert_eq!(verified.destination, DESTINATION);
        assert_eq!(verified.blockhash, BLOCKHASH);
        assert_eq!(verified.profile, RecoveryProfile::Slip10Seed);
        assert_eq!(
            verified.path,
            Some(RecoveryPath {
                account: f.account,
                change: f.change
            })
        );
    }
}

#[test]
#[ignore = "native proofs; run serially under resource limits"]
fn ed25519_seed_matches_independent_rfc8032_vectors() {
    for vector in [RFC_TEST_1, RFC_TEST_2] {
        let bytes = prove_ed25519_seed(&vector.secret_key, &DESTINATION, &BLOCKHASH).unwrap();
        let verified = verify_ed25519_seed(&bytes).unwrap();
        assert_eq!(
            verified.address, vector.expected_public_key,
            "{}",
            vector.label
        );
        assert_eq!(verified.destination, DESTINATION);
        assert_eq!(verified.blockhash, BLOCKHASH);
        assert_eq!(verified.profile, RecoveryProfile::Ed25519Seed);
        assert_eq!(verified.path, None);
    }
}

#[test]
#[ignore = "two native proofs and adversarial verification; run serially under resource limits"]
fn native_proofs_bind_public_context_path_and_required_profile() {
    let f = fixture();
    let proofs = [
        prove_slip10_seed(&f.seed, &DESTINATION, &BLOCKHASH, f.account, f.change).unwrap(),
        prove_ed25519_seed(&f.child, &DESTINATION, &BLOCKHASH).unwrap(),
    ];
    assert_eq!(verify_slip10_seed(&proofs[0]).unwrap().address, f.address);
    assert_eq!(verify_ed25519_seed(&proofs[1]).unwrap().address, f.address);
    for (index, bytes) in proofs.iter().enumerate() {
        assert!(crate::bip39_to_solana::verify(bytes).is_err());
        if index == 0 {
            assert!(verify_ed25519_seed(bytes).is_err());
        } else {
            assert!(verify_slip10_seed(bytes).is_err());
        }
        for mutation in 0..9 {
            let mut artifact: RecoveryArtifact = postcard::from_bytes(bytes).unwrap();
            match mutation {
                // Use another valid canonical point to exercise binding beyond decoding.
                0 => artifact.address = RFC_TEST_1.expected_public_key,
                1 => artifact.address[31] ^= 128,
                2 => artifact.destination[0] ^= 1,
                3 => artifact.blockhash[0] ^= 1,
                4 => {
                    artifact.path = Some(RecoveryPath {
                        account: 1,
                        change: 0,
                    })
                }
                5 => {
                    artifact.path = Some(RecoveryPath {
                        account: 0,
                        change: 1,
                    })
                }
                6 => {
                    artifact.profile_tag = if index == 0 { 11 } else { 10 };
                    artifact.path = if index == 0 {
                        None
                    } else {
                        Some(RecoveryPath {
                            account: 0,
                            change: 0,
                        })
                    };
                }
                7 => artifact.proof_bytes.push(0),
                _ => artifact.proof_bytes.pop().map(|_| ()).unwrap(),
            }
            reject_both(&encode(&artifact));
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        reject_both(&trailing);
    }
}

#[test]
#[ignore = "native proofs; run serially under resource limits"]
fn wrong_seed_proves_its_own_address_but_cannot_claim_the_target() {
    let f = fixture();
    let mut wrong_seed64 = f.seed;
    wrong_seed64[0] ^= 1;
    let mut wrong_seed32 = f.child;
    wrong_seed32[0] ^= 1;
    let proofs = [
        prove_slip10_seed(&wrong_seed64, &DESTINATION, &BLOCKHASH, 0, 0).unwrap(),
        prove_ed25519_seed(&wrong_seed32, &DESTINATION, &BLOCKHASH).unwrap(),
    ];
    assert_ne!(verify_slip10_seed(&proofs[0]).unwrap().address, f.address);
    assert_ne!(verify_ed25519_seed(&proofs[1]).unwrap().address, f.address);
    for bytes in proofs {
        let mut artifact: RecoveryArtifact = postcard::from_bytes(&bytes).unwrap();
        artifact.address = f.address;
        reject_both(&encode(&artifact));
    }
}

fn boundary_override(boundary: usize) -> WitnessOverrides {
    let f = fixture();
    let mut overrides = WitnessOverrides::default();
    match boundary {
        0 => {
            let mut child = f.child;
            child[7] ^= 1;
            overrides.child_seed = Some(child);
        }
        1 => {
            let mut digest: [u8; 64] = Sha512::digest(f.child).into();
            digest[7] ^= 1;
            overrides.expanded_digest = Some(digest);
        }
        2 => {
            let mut scalar = f.scalar;
            scalar[7] ^= 1;
            overrides.scalar = Some(scalar);
        }
        _ => unreachable!(),
    }
    overrides
}

fn reject_adversarial(
    result: std::thread::Result<Result<Vec<u8>, crate::Plonky3Error>>,
    slip: bool,
) {
    reject_adversarial_with(
        result,
        if slip {
            verify_slip10_seed
        } else {
            verify_ed25519_seed
        },
    );
}

fn reject_adversarial_with(
    result: std::thread::Result<Result<Vec<u8>, crate::Plonky3Error>>,
    verify: fn(&[u8]) -> Result<VerifiedRecovery, crate::Plonky3Error>,
) {
    match result {
        Ok(Ok(bytes)) => {
            let verified = verify(&bytes);
            assert!(matches!(verified, Err(crate::Plonky3Error::Verify(_))));
            println!("adversarial_rejection=native_verifier");
        }
        Ok(Err(error)) => {
            assert!(matches!(error, crate::Plonky3Error::Prove(_)));
            println!("adversarial_rejection=native_prover");
        }
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[test]
#[ignore = "three adversarial native proofs; run serially under resource limits"]
fn slip10_honest_producers_reject_regenerated_consumers_at_private_boundaries() {
    let f = fixture();
    for boundary in 0..3 {
        reject_adversarial(
            std::panic::catch_unwind(|| {
                prove_slip10_seed_with_overrides(
                    &f.seed,
                    &DESTINATION,
                    &BLOCKHASH,
                    0,
                    0,
                    boundary_override(boundary),
                )
            }),
            true,
        );
    }
}

#[test]
#[ignore = "two adversarial native proofs; run serially under resource limits"]
fn ed25519_honest_producers_reject_regenerated_consumers_at_private_boundaries() {
    let f = fixture();
    for boundary in 1..3 {
        reject_adversarial(
            std::panic::catch_unwind(|| {
                prove_ed25519_seed_with_overrides(
                    &f.child,
                    &DESTINATION,
                    &BLOCKHASH,
                    boundary_override(boundary),
                )
            }),
            false,
        );
    }
}

// Public vectors copied from ed25519_air/nist_tests.rs, RFC 8032 section 7.1.
struct Rfc8032Vector {
    label: &'static str,
    secret_key: [u8; 32],
    expected_public_key: [u8; 32],
}

/// RFC 8032 §7.1 TEST 1.
const RFC_TEST_1: Rfc8032Vector = Rfc8032Vector {
    label: "RFC 8032 §7.1 TEST 1",
    secret_key: [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ],
    expected_public_key: [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ],
};

/// RFC 8032 §7.1 TEST 2.
const RFC_TEST_2: Rfc8032Vector = Rfc8032Vector {
    label: "RFC 8032 §7.1 TEST 2",
    secret_key: [
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e,
        0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8,
        0xa6, 0xfb,
    ],
    expected_public_key: [
        0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e,
        0xbc, 0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4,
        0x66, 0x0c,
    ],
};

#[test]
#[ignore = "native compact proofs; run serially under resource limits"]
fn compact_seed_vectors_context_profile_and_wrong_seed() {
    for vector in [RFC_TEST_1, RFC_TEST_2] {
        let bytes =
            prove_ed25519_seed_compact(&vector.secret_key, &DESTINATION, &BLOCKHASH).unwrap();
        let verified = verify_ed25519_seed_compact(&bytes).unwrap();
        assert_eq!(verified.address, vector.expected_public_key);
        assert_eq!(verified.profile, RecoveryProfile::Ed25519SeedCompact);
        assert_eq!(verified.path, None);
        assert!(verify_ed25519_seed(&bytes).is_err());
        assert!(verify_slip10_seed(&bytes).is_err());
        for mutation in 0..5 {
            let mut artifact: RecoveryArtifact = postcard::from_bytes(&bytes).unwrap();
            match mutation {
                0 => artifact.destination[0] ^= 1,
                1 => artifact.blockhash[0] ^= 1,
                2 => artifact.address = fixture().address,
                3 => artifact.profile_tag = ED25519_SEED_PROFILE_TAG,
                _ => {
                    artifact.path = Some(RecoveryPath {
                        account: 0,
                        change: 0,
                    })
                }
            }
            let changed = encode(&artifact);
            assert!(verify_ed25519_seed_compact(&changed).is_err());
            if mutation == 3 {
                assert!(matches!(
                    verify_ed25519_seed(&changed),
                    Err(crate::Plonky3Error::Verify(_))
                ));
            }
        }
        let mut wrong = vector.secret_key;
        wrong[0] ^= 1;
        let bytes = prove_ed25519_seed_compact(&wrong, &DESTINATION, &BLOCKHASH).unwrap();
        assert_ne!(
            verify_ed25519_seed_compact(&bytes).unwrap().address,
            vector.expected_public_key
        );
        let mut artifact: RecoveryArtifact = postcard::from_bytes(&bytes).unwrap();
        artifact.address = vector.expected_public_key;
        assert!(verify_ed25519_seed_compact(&encode(&artifact)).is_err());
    }
    let bytes = prove_ed25519_seed(&fixture().child, &DESTINATION, &BLOCKHASH).unwrap();
    let mut artifact: RecoveryArtifact = postcard::from_bytes(&bytes).unwrap();
    artifact.profile_tag = ED25519_SEED_COMPACT_PROFILE_TAG;
    assert!(matches!(
        verify_ed25519_seed_compact(&encode(&artifact)),
        Err(crate::Plonky3Error::Verify(_))
    ));
}

#[test]
#[ignore = "adversarial native compact proofs; run serially under resource limits"]
fn compact_seed_regenerated_downstream_rejects_sha_faults() {
    use core::borrow::Borrow;
    use p3_field::PrimeField32;
    for fault in 0..3 {
        let f = fixture();
        let trace = crate::compact_seed_sha::generate_faulty_trace::<crate::Val>(&f.child, fault);
        let width = crate::compact_seed_sha::WIDTH;
        let row: &crate::compact_seed_sha::Cols<crate::Val> =
            trace.values[80 * width..81 * width].borrow();
        let digest = core::array::from_fn(|byte| {
            (0..8).fold(0u8, |acc, bit| {
                acc | ((row.digest[byte / 8][8 * (7 - byte % 8) + bit].as_canonical_u32() as u8)
                    << bit)
            })
        });
        let result = std::panic::catch_unwind(|| {
            prove_ed25519_seed_compact_with_overrides(
                &f.child,
                &DESTINATION,
                &BLOCKHASH,
                WitnessOverrides {
                    expanded_digest: Some(digest),
                    compact_fault: Some(fault),
                    ..Default::default()
                },
            )
        });
        reject_adversarial_with(result, verify_ed25519_seed_compact);
    }
    for boundary in [1, 2] {
        let result = std::panic::catch_unwind(|| {
            prove_ed25519_seed_compact_with_overrides(
                &fixture().child,
                &DESTINATION,
                &BLOCKHASH,
                boundary_override(boundary),
            )
        });
        reject_adversarial_with(result, verify_ed25519_seed_compact);
    }
}
