use super::*;
use ed25519_dalek::SigningKey;
fn decode<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}
fn statement(profile: Profile, path: Option<Path>, address: [u8; 32]) -> Statement {
    Statement {
        profile,
        path,
        address,
        destination: [17; 32],
        blockhash: [34; 32],
    }
}
fn check(s: &Statement, seed: &[u8], overrides: Overrides) -> bool {
    let mut results = Vec::new();
    for cp in [false, true] {
        let r = build_with_config(s, CandidateConfig::new(cp, 96, 1).unwrap()).unwrap();
        results.push(match witness(&r, s, seed, overrides.clone()) {
            Ok(w) => r.circuit.constraint_system().verify(&w).is_ok(),
            Err(_) => false,
        });
    }
    assert_eq!(
        results[0], results[1],
        "compiler options must agree on every positive and negative fixture"
    );
    results[0]
}
#[test]
fn rfc8032_fixtures() {
    for (seed, address) in [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ),
    ] {
        let seed = decode::<32>(seed);
        let address = decode(address);
        assert_eq!(
            SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
            address
        );
        assert!(check(
            &statement(Profile::Ed25519Seed, None, address),
            &seed,
            Overrides::default()
        ));
    }
}
#[test]
fn slip10_default_and_nondefault_fixture() {
    // Same independently generated Python HMAC/OpenSSL fixtures as the Plonky3 comparison.
    let seed = decode::<64>(
        "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
    );
    for (account, change, child, address) in [
        (
            0,
            0,
            "37df573b3ac4ad5b522e064e25b63ea16bcbe79d449e81a0268d1047948bb445",
            "f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f7",
        ),
        (
            5,
            2,
            "73370825aef44e9b582b76da3f73d78e0f786848526aac41be5c77610fb03077",
            "62c7dd318513db7c62a3d6928da6261bf76c8ec5a054172409269fa048ff6a3c",
        ),
    ] {
        let path = Path { account, change };
        let child = decode::<32>(child);
        let address = decode(address);
        assert_eq!(derive_child(&seed, path), child);
        assert_eq!(
            SigningKey::from_bytes(&child).verifying_key().to_bytes(),
            address
        );
        assert!(check(
            &statement(Profile::Slip10Seed, Some(path), address),
            &seed,
            Overrides::default()
        ));
        assert!(check(
            &statement(Profile::Ed25519Seed, None, address),
            &child,
            Overrides::default()
        ));
    }
}
#[test]
fn disconnected_child_digest_and_scalar_fail_with_regenerated_consumers() {
    let seed = [7u8; 64];
    let path = Path {
        account: 0,
        change: 0,
    };
    let original = derive_child(&seed, path);
    let bad_child = [8u8; 32];
    let bad_address = SigningKey::from_bytes(&bad_child)
        .verifying_key()
        .to_bytes();
    assert!(!check(
        &statement(Profile::Slip10Seed, Some(path), bad_address),
        &seed,
        Overrides {
            child: Some(bad_child),
            ..Default::default()
        }
    ));
    // Regenerate scalar and the public point from a substituted digest.
    let bad_digest: [u8; 64] = Sha512::digest(bad_child).into();
    assert!(!check(
        &statement(Profile::Ed25519Seed, None, bad_address),
        &original,
        Overrides {
            digest: Some(bad_digest),
            ..Default::default()
        }
    ));
    let mut scalar: [u8; 32] = bad_digest[..32].try_into().unwrap();
    scalar[0] &= 248;
    scalar[31] = (scalar[31] & 127) | 64;
    assert!(!check(
        &statement(Profile::Ed25519Seed, None, bad_address),
        &original,
        Overrides {
            scalar: Some(scalar),
            ..Default::default()
        }
    ));
}
#[test]
fn canonical_field_and_point_output_tampering_fail() {
    use binius_circuits::bignum::{BigUint, PseudoMersennePrimeField, biguint_lt};
    let b = CircuitBuilder::new();
    let f = PseudoMersennePrimeField::new(&b, 256, &[19, 0, 0, 1 << 63]);
    let x = BigUint::new_witness(&b, 4);
    b.assert_true("canonical", biguint_lt(&b, &x, f.modulus()));
    let c = b.build();
    let mut w = c.new_witness_filler();
    let mut limbs = gadgets::modulus().to_u64_digits();
    limbs.resize(4, 0);
    x.populate_limbs(&mut w, &limbs);
    assert!(c.populate_wire_witness(&mut w).is_err());
    let seed = [9u8; 32];
    let mut address = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    address[31] ^= 128;
    assert!(!check(
        &statement(Profile::Ed25519Seed, None, address),
        &seed,
        Overrides::default()
    ));
    address[31] ^= 128;
    let good = statement(Profile::Ed25519Seed, None, address);
    let r = build(&good).unwrap();
    let values = witness(&r, &good, &seed, Overrides::default()).unwrap();
    for wire in [r.point_x[0], r.point_y[0]] {
        let mut tampered = values.clone();
        let index = r.circuit.witness_index(wire);
        tampered[index] = Word::from_u64(tampered[index].as_u64() ^ 1);
        assert!(r.circuit.constraint_system().verify(&tampered).is_err());
    }
    address[0] ^= 1;
    assert!(!check(
        &statement(Profile::Ed25519Seed, None, address),
        &seed,
        Overrides::default()
    ));
}
#[test]
fn strict_metadata_and_artifact_decoding() {
    let s = statement(Profile::Ed25519Seed, None, [3; 32]);
    let a = Artifact {
        config: CandidateConfig::benchmark_control(),
        statement: s.clone(),
        proof: vec![1, 2],
    };
    let bytes = a.encode().unwrap();
    assert_eq!(Artifact::decode(&bytes).unwrap().statement, s);
    for i in [0, 1, 2, 3, 20, 24, 28, 29] {
        let mut changed = bytes.clone();
        changed[i] ^= 128;
        assert!(Artifact::decode(&changed).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(Artifact::decode(&trailing).is_err());
    for path in [
        Path {
            account: 1 << 31,
            change: 0,
        },
        Path {
            account: 0,
            change: u32::MAX,
        },
    ] {
        assert!(
            statement(Profile::Slip10Seed, Some(path), [0; 32])
                .validate()
                .is_err()
        );
    }
    assert!(verify_slip10(&s, &a).is_err());
}
#[test]
#[ignore = "native IronSpartan proof and adversarial transcript checks; run serially"]
fn proof_public_context_and_trailing_negatives() {
    let seed = [9u8; 32];
    let s = statement(
        Profile::Ed25519Seed,
        None,
        SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
    );
    let artifact = prove(s.clone(), &seed).unwrap();
    verify_ed25519(&s, &artifact).unwrap();
    let prepared = PreparedVerifier::ed25519().unwrap();
    prepared
        .verify_encoded(&s, &artifact.encode().unwrap())
        .unwrap();
    prepared.verify(&s, &artifact).unwrap(); // Reuse must start a fresh transcript.
    let mut trailing = artifact.encode().unwrap();
    trailing.push(0);
    assert!(prepared.verify_encoded(&s, &trailing).is_err());
    for kind in 0..5 {
        let mut a = artifact.clone();
        match kind {
            0 => a.statement.destination[0] ^= 1,
            1 => a.statement.blockhash[0] ^= 1,
            2 => a.statement.address[0] ^= 1,
            3 => {
                a.statement.profile = Profile::Slip10Seed;
                a.statement.path = Some(Path {
                    account: 0,
                    change: 0,
                });
            }
            _ => a.proof.push(0),
        }
        assert!(verify(&a.statement, &a).is_err());
        assert!(prepared.verify(&a.statement, &a).is_err());
        assert!(prepared.verify(&s, &a).is_err());
    }
    let mut a = artifact;
    a.proof[0] ^= 1;
    assert!(verify_ed25519(&s, &a).is_err());
    assert!(prepared.verify(&s, &a).is_err());
}

#[test]
fn wrong_ed25519_seed_and_replaced_public_target_fail() {
    let seed = [9u8; 32];
    let wrong_seed = [10u8; 32];
    let address = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let wrong_address = SigningKey::from_bytes(&wrong_seed)
        .verifying_key()
        .to_bytes();
    assert_ne!(address, wrong_address);
    assert!(!check(
        &statement(Profile::Ed25519Seed, None, address),
        &wrong_seed,
        Overrides::default(),
    ));
    assert!(!check(
        &statement(Profile::Ed25519Seed, None, wrong_address),
        &seed,
        Overrides::default(),
    ));
}

#[test]
#[ignore = "native IronSpartan SLIP-0010 roundtrip and path negatives; run serially"]
fn proof_slip10_roundtrip_and_changed_paths_fail() {
    let seed = [7u8; 64];
    let path = Path {
        account: 0,
        change: 0,
    };
    let child = derive_child(&seed, path);
    let address = SigningKey::from_bytes(&child).verifying_key().to_bytes();
    let s = statement(Profile::Slip10Seed, Some(path), address);
    let artifact = prove(s.clone(), &seed).unwrap();
    verify_slip10(&s, &artifact).unwrap();
    let prepared = PreparedVerifier::slip10(path).unwrap();
    prepared
        .verify_encoded(&s, &artifact.encode().unwrap())
        .unwrap();
    prepared.verify(&s, &artifact).unwrap();
    assert!(
        PreparedVerifier::ed25519()
            .unwrap()
            .verify(&s, &artifact)
            .is_err()
    );
    for changed_path in [
        Path {
            account: 1,
            change: 0,
        },
        Path {
            account: 0,
            change: 1,
        },
    ] {
        let mut changed = artifact.clone();
        changed.statement.path = Some(changed_path);
        // Both metadata copies agree; rejection must come from the native proof.
        assert!(verify_slip10(&changed.statement, &changed).is_err());
        assert!(prepared.verify(&changed.statement, &changed).is_err());
        let wrong_path = PreparedVerifier::slip10(changed_path).unwrap();
        assert!(wrong_path.verify(&changed.statement, &changed).is_err());
    }
}

mod finalized_public_evaluation {
    use binius_field::Field;
    use binius_spartan_frontend::circuit_builder::{
        CircuitBuilder, ConstraintBuilder, InstanceGenerator,
    };
    use binius_spartan_verifier::wrapper::circuit_elem::CircuitElem;
    use binius_verifier::config::B128 as F;
    use std::{cell::RefCell, rc::Rc, sync::Arc};
    type Elem = CircuitElem<F, InstanceGenerator<F>>;

    fn setup() -> (Rc<RefCell<InstanceGenerator<F>>>, Elem, Elem) {
        let mut builder = ConstraintBuilder::<F>::new();
        let a = builder.alloc_inout();
        let b = builder.alloc_inout();
        let output = builder.alloc_inout();
        let product = builder.mul(a, b);
        builder.assert_eq(product, output);
        let (_, layout) = builder.build().finalize();
        let generator = Rc::new(RefCell::new(InstanceGenerator::new(Arc::new(layout))));
        let aw = generator.borrow_mut().write_inout(a, F::ONE);
        let bw = generator
            .borrow_mut()
            .write_inout(b, F::MULTIPLICATIVE_GENERATOR);
        generator
            .borrow_mut()
            .write_inout(output, F::MULTIPLICATIVE_GENERATOR);
        let left = Elem::wire(&generator, aw);
        let right = Elem::wire(&generator, bw);
        assert!(matches!(left.clone() * right.clone(), Elem::Wire { .. }));
        (generator, left, right)
    }

    #[test]
    fn fixed_and_variable_operations_fold_only_after_seal() {
        let (generator, a, b) = setup();
        assert!(!generator.borrow().public_evaluation_is_final());
        let frozen = generator.borrow_mut().finalize_public(3, 0).unwrap();
        assert!(
            matches!(a.clone() * b.clone(), Elem::Constant(v) if v == F::MULTIPLICATIVE_GENERATOR)
        );
        let outputs = Elem::combine_varlen(
            &[&a, &b],
            2,
            |values| vec![values[0] + values[1], values[0] * values[1]],
            |builder, wires| {
                let sum = builder.add(wires[0], wires[1]);
                let product = builder.mul(wires[0], wires[1]);
                vec![sum, product]
            },
        );
        assert!(
            matches!(outputs[0], Elem::Constant(v) if v == F::ONE + F::MULTIPLICATIVE_GENERATOR)
        );
        assert!(matches!(outputs[1], Elem::Constant(v) if v == F::MULTIPLICATIVE_GENERATOR));
        assert_eq!(generator.borrow().public(), frozen.as_slice());
    }

    #[test]
    fn private_values_are_never_folded() {
        use binius_spartan_frontend::circuit_builder::WireAllocator;
        use binius_spartan_frontend::constraint_system::WireKind;
        let mut builder = ConstraintBuilder::<F>::new();
        let a = builder.alloc_inout();
        let key = builder.alloc_precommit();
        let (_, layout) = builder.build().finalize();
        let generator = Rc::new(RefCell::new(InstanceGenerator::new(Arc::new(layout))));
        let mut inout = WireAllocator::new(WireKind::InOut);
        let mut precommit = WireAllocator::new(WireKind::Precommit);
        let aw = inout.alloc();
        let kw = precommit.alloc();
        assert_eq!(aw, a);
        assert_eq!(kw, key);
        let public = generator.borrow_mut().write_inout(aw, F::ONE);
        let private = generator.borrow_mut().placeholder_precommit(kw);
        generator
            .borrow_mut()
            .finalize_public(inout.len(), precommit.len())
            .unwrap();
        let a = Elem::wire(&generator, public);
        let private = Elem::wire(&generator, private);
        assert!(matches!(a * private, Elem::Wire { wire, .. } if wire.value().is_none()));
    }

    #[test]
    #[should_panic(expected = "all combined CircuitElems must come from the same channel")]
    fn sealed_folding_preserves_builder_ownership_check() {
        let (left, a, _) = setup();
        let (_, b, _) = setup();
        left.borrow_mut().finalize_public(3, 0).unwrap();
        let _ = a * b;
    }

    #[test]
    #[should_panic(expected = "alive public write after finalization")]
    fn alive_public_write_after_seal_is_rejected() {
        use binius_spartan_frontend::constraint_system::ConstraintWire;
        let (generator, _, _) = setup();
        generator.borrow_mut().finalize_public(3, 0).unwrap();
        generator
            .borrow_mut()
            .write_inout(ConstraintWire::inout(0), F::ZERO);
    }
}

#[test]
fn candidate_configuration_validation_and_binding() {
    for (q, rate) in [(0, 1), (95, 1), (129, 1), (96, 0), (128, 5), (96, u8::MAX)] {
        assert!(CandidateConfig::new(true, q, rate).is_err());
    }
    let s = statement(Profile::Ed25519Seed, None, [3; 32]);
    let mut ids = std::collections::BTreeSet::new();
    let mut messages = std::collections::BTreeSet::new();
    for cp in [false, true] {
        for q in [96, 112, 128, 211] {
            for rate in [1, 2, 3, 4] {
                let config = CandidateConfig::new(cp, q, rate).unwrap();
                assert!(ids.insert(config.id()));
                assert!(messages.insert(config.message(&s).unwrap()));
                let artifact = Artifact {
                    config,
                    statement: s.clone(),
                    proof: vec![],
                };
                assert_eq!(
                    Artifact::decode(&artifact.encode().unwrap())
                        .unwrap()
                        .config,
                    config
                );
            }
        }
    }
}

#[test]
#[ignore = "all public fixture configurations; actual full ZK proofs; run serially"]
fn candidate_query_compiler_matrix_roundtrip_and_negatives() {
    for profile in [Profile::Ed25519Seed, Profile::Slip10Seed] {
        let seed: Vec<u8> = if profile == Profile::Ed25519Seed {
            vec![9; 32]
        } else {
            vec![7; 64]
        };
        let path = (profile == Profile::Slip10Seed).then_some(Path {
            account: 5,
            change: 2,
        });
        let child = match path {
            Some(p) => derive_child(seed.as_slice().try_into().unwrap(), p),
            None => seed.as_slice().try_into().unwrap(),
        };
        let s = statement(
            profile,
            path,
            SigningKey::from_bytes(&child).verifying_key().to_bytes(),
        );
        for cp in [false, true] {
            for q in [96, 112, 128, 211] {
                for rate in [1, 2, 3, 4] {
                    let config = CandidateConfig::new(cp, q, rate).unwrap();
                    let artifact = prove_with_config(s.clone(), &seed, config).unwrap();
                    let prepared = PreparedVerifier::with_config(profile, path, config).unwrap();
                    prepared
                        .verify_encoded(&s, &artifact.encode().unwrap())
                        .unwrap();
                    prepared.verify(&s, &artifact).unwrap();
                    let other = CandidateConfig::new(!cp, q, rate).unwrap();
                    let wrong_selection =
                        PreparedVerifier::with_config(profile, path, other).unwrap();
                    assert!(wrong_selection.verify(&s, &artifact).is_err());
                    for kind in 0..7 {
                        let mut changed = artifact.clone();
                        match kind {
                            0 => changed.statement.destination[0] ^= 1,
                            1 => changed.statement.blockhash[0] ^= 1,
                            2 => changed.statement.address[0] ^= 1,
                            3 => changed.proof.push(0), // Must fail strict transcript finalization.
                            4 => changed.proof[0] ^= 1,
                            5 => {
                                changed.config =
                                    CandidateConfig::new(cp, if q == 96 { 128 } else { 96 }, rate)
                                        .unwrap()
                            }
                            _ => {
                                changed.config =
                                    CandidateConfig::new(cp, q, if rate == 1 { 2 } else { 1 })
                                        .unwrap()
                            }
                        }
                        assert!(prepared.verify(&changed.statement, &changed).is_err());
                        assert!(prepared.verify(&s, &changed).is_err());
                    }
                    // Relabeling metadata cannot make a proof fit another trusted setup.
                    let mut relabeled = artifact.clone();
                    relabeled.config = other;
                    assert!(wrong_selection.verify(&s, &relabeled).is_err());
                    if let Some(p) = path {
                        let changed_path = Path {
                            account: p.account + 1,
                            change: p.change,
                        };
                        let mut changed = artifact.clone();
                        changed.statement.path = Some(changed_path);
                        let wrong_path =
                            PreparedVerifier::with_config(profile, Some(changed_path), config)
                                .unwrap();
                        assert!(wrong_path.verify(&changed.statement, &changed).is_err());
                    }
                }
            }
        }
    }
}

#[test]
fn wrong_rate_negative_always_selects_another_trusted_rate() {
    for rate in [1, 2, 3, 4] {
        let other_rate = if rate == 1 { 2 } else { 1 };
        let selected = CandidateConfig::new(false, 128, rate).unwrap();
        let other = CandidateConfig::new(false, 128, other_rate).unwrap();
        assert_ne!(selected, other);
        assert_ne!(selected.id(), other.id());
        assert_ne!(selected.bytes(), other.bytes());
    }
}

#[test]
fn query_count_targets_are_independently_pinned() {
    for (rate, expected) in [
        (1, [232, 270, 309]),
        (2, [142, 166, 189]),
        (3, [116, 135, 155]),
        (4, [106, 123, 141]),
    ] {
        let counts = [96, 112, 128].map(|q| {
            CandidateConfig::new(true, q, rate)
                .unwrap()
                .expected_query_count()
        });
        assert_eq!(counts, expected);
        assert!(counts[0] < counts[1] && counts[1] < counts[2]);
        // Independent spelling of the unique-decoding-radius formula.
        for (target, count) in [96, 112, 128].into_iter().zip(counts) {
            let rho = 2.0_f64.powi(-(rate as i32));
            assert_eq!(
                count,
                ((target as f64) / -(0.5 * (1.0 + rho)).log2()).ceil() as usize
            );
        }
    }
}

#[test]
#[ignore = "canonical setup query count and ZK disclosure geometry; run serially"]
fn actual_query_counts_change_with_selected_target() {
    for profile in [Profile::Ed25519Seed, Profile::Slip10Seed] {
        let path = (profile == Profile::Slip10Seed).then_some(Path {
            account: 0,
            change: 0,
        });
        let s = statement(profile, path, [0; 32]);
        for cp in [false, true] {
            let r = build_with_config(&s, CandidateConfig::new(cp, 96, 1).unwrap()).unwrap();
            for rate in [1, 2, 3, 4] {
                let mut actual = Vec::new();
                for q in [96, 112, 128, 211] {
                    println!("canonical_setup_profile={profile:?};cp={cp};target={q};rate={rate}");
                    let config = CandidateConfig::new(cp, q, rate).unwrap();
                    let verifier = config.setup(&r.circuit).unwrap();
                    actual.push(verifier.basefold_compiler().fri_params().n_test_queries());
                    // No incomplete v1 verifier seed may be exported for later downgrade.
                    assert!(
                        binius_utils::SerializeBytes::serialize(&verifier, Vec::new()).is_err()
                    );
                }
                assert!(actual[0] < actual[1] && actual[1] < actual[2]);
            }
        }
    }
}

#[test]
fn mismatched_trusted_configuration_rejects_before_setup() {
    let s = statement(Profile::Ed25519Seed, None, [3; 32]);
    let artifact = Artifact {
        config: CandidateConfig::benchmark_control(),
        statement: s.clone(),
        proof: vec![],
    };
    let selected = CandidateConfig::new(false, 128, 1).unwrap();
    assert_eq!(
        verify_with_config(&s, &artifact, selected)
            .unwrap_err()
            .to_string(),
        "wrong trusted candidate configuration"
    );
}

#[test]
fn vendor_setup_rejects_implicit_target_bad_parameters_and_restore() {
    use binius_utils::{DeserializeBytes, SerializationError};
    let b = CircuitBuilder::new();
    let public = b.add_inout();
    b.assert_eq("tiny test", public, b.add_constant_64(0));
    let circuit = b.build();
    let cs = circuit.constraint_system();
    assert!(matches!(
        ZKVerifier::<ActiveHashSuite>::setup(cs.clone(), 1),
        Err(binius_verifier::zk_config::Error::UnsupportedCandidateParameters(_))
    ));
    for (rate, target) in [
        (0, 96),
        (5, 96),
        (usize::MAX, 128),
        (1, 0),
        (1, 95),
        (2, 129),
    ] {
        assert!(matches!(
            ZKVerifier::<ActiveHashSuite>::setup_with_query_target(cs.clone(), rate, target),
            Err(binius_verifier::zk_config::Error::UnsupportedCandidateParameters(_))
        ));
    }
    for bytes in [&[][..], &[1, 0, 0, 0][..], &[2, 0, 0, 0][..]] {
        assert!(matches!(
            ZKVerifier::<ActiveHashSuite>::deserialize(bytes),
            Err(SerializationError::InvalidConstruction { .. })
        ));
    }
}

mod finalized_public_field_conformance {
    use binius_field::{BinaryField1b as B1, ExtensionField, Field, FieldOps};
    use binius_spartan_frontend::{
        circuit_builder::{CircuitBuilder, ConstraintBuilder, InstanceGenerator, WireAllocator},
        constraint_system::WireKind,
    };
    use binius_spartan_verifier::wrapper::circuit_elem::CircuitElem;
    use binius_verifier::config::B128 as F;
    use binius_verifier::ring_switch::eval_rs_eq;
    use std::{cell::RefCell, rc::Rc, sync::Arc};

    type Elem = CircuitElem<F, InstanceGenerator<F>>;
    type Symbolic = CircuitElem<F, ConstraintBuilder<F>>;
    const DEGREE: usize = <F as ExtensionField<B1>>::DEGREE;

    fn basis(index: usize) -> F {
        <F as ExtensionField<B1>>::basis(index)
    }

    fn dense_row(row: usize, seed: usize) -> F {
        <F as ExtensionField<B1>>::from_bases((0..DEGREE).map(|column| {
            if (row * 73 + column * 29 + row * column * 11 + seed) % 17 < 8 {
                B1::ONE
            } else {
                B1::ZERO
            }
        }))
    }

    #[test]
    fn square_transpose_matches_coefficients_before_and_after_finalization() {
        let mut off_diagonal = vec![F::ZERO; DEGREE];
        off_diagonal[0] = basis(DEGREE - 1);
        let mut sparse = vec![F::ZERO; DEGREE];
        for (row, column) in [(0, 1), (3, 65), (65, 2), (127, 126), (61, 61)] {
            sparse[row] += basis(column);
        }
        let corpus = [
            ("zero", vec![F::ZERO; DEGREE]),
            ("off-diagonal", off_diagonal),
            ("sparse", sparse),
            (
                "dense-5",
                (0..DEGREE).map(|row| dense_row(row, 5)).collect(),
            ),
            (
                "dense-11",
                (0..DEGREE).map(|row| dense_row(row, 11)).collect(),
            ),
        ];
        for (name, values) in corpus {
            // Construct columns independently through the public coefficient interfaces.
            let expected: Vec<F> = (0..DEGREE)
                .map(|column| {
                    <F as ExtensionField<B1>>::from_bases(
                        values
                            .iter()
                            .map(|value| <F as ExtensionField<B1>>::get_base(value, column)),
                    )
                })
                .collect();
            let mut native = values.clone();
            <F as ExtensionField<B1>>::square_transpose(&mut native);
            assert_eq!(native, expected, "native transpose: {name}");

            // Record the real Wire gadget schedule, keeping its outputs alive in the layout.
            let builder = Rc::new(RefCell::new(ConstraintBuilder::<F>::new()));
            let input_ids: Vec<_> = (0..DEGREE)
                .map(|_| builder.borrow_mut().alloc_inout())
                .collect();
            let mut symbolic: Vec<_> = input_ids
                .iter()
                .map(|&wire| Symbolic::wire(&builder, wire))
                .collect();
            <Symbolic as FieldOps>::square_transpose::<B1>(&mut symbolic);
            for (output, &value) in symbolic.iter().zip(&expected) {
                let mut builder = builder.borrow_mut();
                let output = output.to_wire(&mut *builder);
                let expected = builder.constant(value);
                builder.assert_eq(output, expected);
            }
            let (_, layout) = Rc::try_unwrap(builder)
                .unwrap()
                .into_inner()
                .build()
                .finalize();
            assert!(layout.n_derived_total() > 0);
            let generator = Rc::new(RefCell::new(InstanceGenerator::new(Arc::new(layout))));
            let mut inout = WireAllocator::new(WireKind::InOut);
            let inputs: Vec<_> = input_ids
                .iter()
                .zip(&values)
                .map(|(&expected_id, &value)| {
                    let id = inout.alloc();
                    assert_eq!(id, expected_id);
                    let wire = generator.borrow_mut().write_inout(id, value);
                    Elem::wire(&generator, wire)
                })
                .collect();
            let mut replayed = inputs.clone();
            assert!(!generator.borrow().public_evaluation_is_final());
            <Elem as FieldOps>::square_transpose::<B1>(&mut replayed);
            for (column, (output, &value)) in replayed.iter().zip(&expected).enumerate() {
                match output {
                    Elem::Wire { wire, .. } => assert_eq!(
                        wire.value(),
                        Some(value),
                        "public gadget transpose: {name}, column {column}"
                    ),
                    Elem::Constant(_) => panic!("expected a Wire before finalization: {name}"),
                }
            }
            let before_seal = generator.borrow().public().to_vec();
            let frozen = generator
                .borrow_mut()
                .finalize_public(inout.len(), 0)
                .unwrap();
            assert_eq!(
                frozen, before_seal,
                "finalization changed public data: {name}"
            );
            assert!(generator.borrow().public_evaluation_is_final());
            let mut sealed = inputs;
            <Elem as FieldOps>::square_transpose::<B1>(&mut sealed);
            for (column, (output, &value)) in sealed.iter().zip(&expected).enumerate() {
                assert!(
                    matches!(output, Elem::Constant(actual) if *actual == value),
                    "sealed transpose must be a matching Constant: {name}, column {column}"
                );
            }
            assert_eq!(generator.borrow().public(), frozen.as_slice());
        }
    }

    #[test]
    fn eval_rs_eq_matches_raw_constants_and_sealed_public_wires() {
        let row_batch: Vec<F> = (0..DEGREE).map(|row| dense_row(row, 23)).collect();
        let cases = [
            ("scalar", 1, vec![], vec![]),
            ("empty-prefix", 0, vec![basis(7)], vec![]),
            (
                "partial-prefix-with-surplus",
                3,
                vec![basis(3), basis(19) + F::ONE, basis(71)],
                vec![basis(11) + F::ONE, basis(91)],
            ),
            (
                "full-prefix",
                4,
                vec![basis(5) + basis(33), basis(67)],
                vec![basis(13), basis(101) + F::ONE],
            ),
        ];
        for (name, n_pack, z, query) in cases {
            let raw = eval_rs_eq(n_pack, &z, &query, &row_batch);
            if n_pack == 0 {
                assert_eq!(raw, F::ZERO);
            }
            if query.is_empty() && z.is_empty() {
                assert_eq!(raw, row_batch[0]);
            }
            let constants = |values: &[F]| {
                values
                    .iter()
                    .copied()
                    .map(Elem::Constant)
                    .collect::<Vec<_>>()
            };
            let constant = eval_rs_eq(
                n_pack,
                &constants(&z),
                &constants(&query),
                &constants(&row_batch),
            );
            assert!(
                matches!(constant, Elem::Constant(value) if value == raw),
                "constant evaluator mismatch: {name}"
            );

            // These public inputs have no pre-seal evaluation schedule to replay.
            let values: Vec<F> = z.iter().chain(&query).chain(&row_batch).copied().collect();
            let mut builder = ConstraintBuilder::<F>::new();
            let input_ids: Vec<_> = values
                .iter()
                .map(|&value| {
                    let input = builder.alloc_inout();
                    let expected = builder.constant(value);
                    builder.assert_eq(input, expected);
                    input
                })
                .collect();
            let (_, layout) = builder.build().finalize();
            assert_eq!(layout.n_derived_total(), 0);
            let generator = Rc::new(RefCell::new(InstanceGenerator::new(Arc::new(layout))));
            let mut inout = WireAllocator::new(WireKind::InOut);
            let inputs: Vec<_> = input_ids
                .into_iter()
                .zip(values)
                .map(|(expected_id, value)| {
                    let id = inout.alloc();
                    assert_eq!(id, expected_id);
                    let wire = generator.borrow_mut().write_inout(id, value);
                    Elem::wire(&generator, wire)
                })
                .collect();
            assert!(
                inputs
                    .iter()
                    .all(|input| matches!(input, Elem::Wire { .. }))
            );
            let before_seal = generator.borrow().public().to_vec();
            let frozen = generator
                .borrow_mut()
                .finalize_public(inout.len(), 0)
                .unwrap();
            assert_eq!(
                frozen, before_seal,
                "finalization changed public data: {name}"
            );
            let (z_wires, rest) = inputs.split_at(z.len());
            let (query_wires, row_wires) = rest.split_at(query.len());
            let sealed = eval_rs_eq(n_pack, z_wires, query_wires, row_wires);
            assert!(
                matches!(sealed, Elem::Constant(value) if value == raw),
                "sealed evaluator must be a matching Constant: {name}"
            );
            assert_eq!(generator.borrow().public(), frozen.as_slice());
        }
    }
}
