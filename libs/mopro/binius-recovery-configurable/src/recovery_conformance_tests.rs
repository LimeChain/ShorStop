//! Explicitly selected full recovery API correctness checks using public fixtures.
use crate::{
    Artifact, CandidateConfig, Path, PreparedVerifier, Profile, Statement, prove_with_config,
};
use binius_verifier::{transcript::Error as TranscriptError, zk_config::Error as BackendError};
use serde_json::{Value, json};
use std::{fs, path::PathBuf};

fn configured_test_target() -> u8 {
    match std::env::var("SHORSTOP_TEST_QUERY_TARGET") {
        Ok(value) => value
            .parse()
            .expect("query target must be an unsigned byte"),
        Err(std::env::VarError::NotPresent) => 128,
        Err(error) => panic!("invalid query target environment: {error}"),
    }
}

fn run_conformance(profile: Profile, path: Option<Path>, seed_hex: &str, address_hex: &str) {
    assert!(
        std::env::var_os("BINIUS_DUMP_PROOF").is_none(),
        "BINIUS_DUMP_PROOF must be absent for recovery conformance"
    );
    let output_root = PathBuf::from(
        std::env::var_os("SHORSTOP_RECOVERY_CONFORMANCE_OUTPUT")
            .filter(|value| !value.is_empty())
            .expect("SHORSTOP_RECOVERY_CONFORMANCE_OUTPUT must name the caller-owned output root"),
    );
    let profile_name = match profile {
        Profile::Ed25519Seed => "ed25519-seed",
        Profile::Slip10Seed => "slip10-seed",
    };
    let expected = Statement {
        profile,
        path,
        address: hex::decode(address_hex).unwrap().try_into().unwrap(),
        destination: [0x11; 32],
        blockhash: [0x22; 32],
    };
    let target = configured_test_target();
    let config = CandidateConfig::new(false, target, 3).unwrap();
    let expected_queries = config.expected_query_count();
    let expected_pad = expected_queries + 1;
    let seed = hex::decode(seed_hex).unwrap();
    // Exactly one honest public-API proof; the address is an independent fixed fixture.
    let artifact = prove_with_config(expected.clone(), &seed, config).unwrap();
    let prepared = PreparedVerifier::with_config(profile, path, config).unwrap();
    let compiler = prepared.verifier.basefold_compiler();
    let actual_queries = compiler.fri_params().n_test_queries();
    assert_eq!(actual_queries, expected_queries);
    let zk_layouts: Vec<_> = compiler
        .layouts()
        .iter()
        .filter(|layout| layout.is_zk)
        .collect();
    assert!(!zk_layouts.is_empty());
    assert!(
        zk_layouts
            .iter()
            .all(|layout| layout.pad_len == expected_pad)
    );

    let encoded = artifact.encode().unwrap();
    prepared.verify_encoded(&expected, &encoded).unwrap();
    let decoded = Artifact::decode(&encoded).unwrap();
    assert_eq!(decoded.config, config);
    assert_eq!(decoded.statement, expected);
    assert_eq!(decoded.proof, artifact.proof);
    assert_eq!(decoded.encode().unwrap(), encoded);
    let mut trailing_encoding = encoded.clone();
    trailing_encoding.push(0);
    assert_eq!(
        Artifact::decode(&trailing_encoding)
            .unwrap_err()
            .to_string(),
        "trailing artifact bytes"
    );

    let mut rejections = Vec::<Value>::new();
    for field in ["destination", "blockhash", "address"] {
        let mut changed = artifact.clone();
        match field {
            "destination" => changed.statement.destination[0] ^= 1,
            "blockhash" => changed.statement.blockhash[0] ^= 1,
            "address" => changed.statement.address[0] ^= 1,
            _ => unreachable!(),
        }
        assert_eq!(changed.config, config);
        assert_eq!(changed.statement.profile, profile);
        assert_eq!(changed.statement.path, path);
        // Matching changed metadata passes preflight and reaches the backend.
        let error = prepared
            .verify_encoded(&changed.statement, &changed.encode().unwrap())
            .expect_err("the existing proof must reject the changed expected statement");
        assert!(
            error.downcast_ref::<BackendError>().is_some(),
            "{field} must fail with binius_verifier::zk_config::Error, got {error:?}"
        );
        rejections.push(json!({
            "changed_field": field,
            "changed_byte_index": 0,
            "metadata_matches_expected": true,
            "outcome": "rejected",
            "boundary": "backend_verify_sig",
            "error_type": "binius_verifier::zk_config::Error",
            "error": format!("{error:?}"),
        }));
    }

    let mut trailing_proof = artifact.clone();
    trailing_proof.proof.push(0);
    assert_eq!(trailing_proof.statement, expected);
    assert_eq!(trailing_proof.config, config);
    let trailing_error = prepared
        .verify_encoded(&expected, &trailing_proof.encode().unwrap())
        .expect_err("one raw trailing proof byte must fail transcript finalization");
    assert!(
        matches!(
            trailing_error.downcast_ref::<TranscriptError>(),
            Some(TranscriptError::TranscriptNotEmpty { remaining: 1 })
        ),
        "expected transcript finalization with exactly one byte remaining, got {trailing_error:?}"
    );

    let report = json!({
        "scope": "full recovery API correctness",
        "profile": profile_name,
        "path": path.map(|path| json!({ "account": path.account, "change": path.change })),
        "configuration": {
            "id": config.id(),
            "constant_propagation": false,
            "query_target_bits": target,
            "log_inv_rate": 3,
            "actual_queries": actual_queries,
            "zk_pad_len": expected_pad,
            "outer_field_bits": crate::FIELD_BITS,
            "hash_output_bits": crate::HASH_BITS,
        },
        "expected_public_statement": {
            "profile": profile_name,
            "path": path.map(|path| json!({ "account": path.account, "change": path.change })),
            "address_hex": hex::encode(expected.address),
            "destination_hex": hex::encode(expected.destination),
            "blockhash_hex": hex::encode(expected.blockhash),
        },
        "honest_proofs_generated": 1,
        "positive": {
            "prepared_verify_encoded": "accepted",
            "artifact_roundtrip_configuration": "preserved",
            "artifact_roundtrip_statement": "preserved",
            "artifact_roundtrip_proof_bytes": "preserved",
            "artifact_reencoding": "identical",
        },
        "strict_artifact_trailing_byte": {
            "outcome": "rejected",
            "boundary": "artifact_decode",
            "error": "trailing artifact bytes",
        },
        "statement_rejections": rejections,
        "raw_trailing_proof_byte": {
            "outcome": "rejected",
            "boundary": "transcript_finalize",
            "error_type": "binius_verifier::transcript::Error::TranscriptNotEmpty",
            "remaining_bytes": 1,
            "error": format!("{trailing_error:?}"),
        },
    });
    // No files are emitted until independent positive verification and all checks pass.
    let output_dir = output_root.join(profile_name);
    fs::create_dir_all(&output_dir).unwrap();
    fs::write(output_dir.join("artifact.bin"), &encoded).unwrap();
    fs::write(output_dir.join("proof.bin"), &artifact.proof).unwrap();
    fs::write(
        output_dir.join("correctness-report.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
}

#[test]
#[ignore = "full recovery correctness; explicitly select and run serially"]
fn ed25519_control_roundtrip_and_context_rejection() {
    run_conformance(
        Profile::Ed25519Seed,
        None,
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    );
}

#[test]
#[ignore = "full recovery correctness; explicitly select and run serially"]
fn slip10_control_roundtrip_and_context_rejection() {
    run_conformance(
        Profile::Slip10Seed,
        Some(Path {
            account: 0,
            change: 0,
        }),
        "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
        "f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f7",
    );
}

#[test]
#[ignore = "fixed recovery instance identity; setup only; explicitly select and run serially"]
fn fixed_control_instance_identities() {
    use binius_core::constraint_system::ConstraintSystem;
    use binius_hash::{StdDigest, hash_serialize};
    use binius_utils::SerializeBytes;

    assert_eq!(ConstraintSystem::SERIALIZATION_VERSION, 10);
    for profile in [Profile::Ed25519Seed, Profile::Slip10Seed] {
        let path = (profile == Profile::Slip10Seed).then_some(Path {
            account: 0,
            change: 0,
        });
        let target = configured_test_target();
        let config = CandidateConfig::new(false, target, 3).unwrap();
        let expected_queries = config.expected_query_count();
        let expected_pad = expected_queries + 1;
        let canonical = Statement {
            profile,
            path,
            address: [0; 32],
            destination: [0; 32],
            blockhash: [0; 32],
        };
        let relation = crate::build_with_config(&canonical, config).unwrap();
        let cs = relation.circuit.constraint_system();
        let fingerprint =
            hash_serialize::<ConstraintSystem, StdDigest>(std::iter::once(cs)).unwrap();
        let inner = json!({
            "constants": { "count": cs.constants.len(), "unit": "64-bit words" },
            "inout": { "count": cs.n_inout, "unit": "64-bit words" },
            "private": { "count": cs.n_private, "unit": "64-bit words" },
            "zero_constraints": { "count": cs.zero_constraints.len(), "unit": "constraint entries" },
            "and_constraints": { "count": cs.and_constraints.len(), "unit": "constraint entries" },
            "imul_constraints": { "count": cs.imul_constraints.len(), "unit": "constraint entries" },
            "bmul_constraints": { "count": cs.bmul_constraints.len(), "unit": "constraint entries" },
        });
        let changed_context = Statement {
            address: [0x33; 32],
            destination: [0x44; 32],
            blockhash: [0x55; 32],
            ..canonical.clone()
        };
        let changed_relation = crate::build_with_config(&changed_context, config).unwrap();
        let changed_fingerprint = hash_serialize::<ConstraintSystem, StdDigest>(std::iter::once(
            changed_relation.circuit.constraint_system(),
        ))
        .unwrap();
        assert_eq!(fingerprint, changed_fingerprint);
        drop(changed_relation);

        let verifier = config.setup(&relation.circuit).unwrap();
        let outer = verifier.outer_iop_verifier().constraint_system();
        let padded_mul_count = outer.mul_constraints().len();
        assert!(padded_mul_count > 0);
        assert!(padded_mul_count.is_power_of_two());
        let padded_mul_log2 = padded_mul_count.ilog2();
        let compiler = verifier.basefold_compiler();
        let schedule = compiler.oracle_schedule();
        let flattened: Vec<_> = schedule.rounds().flatten().copied().collect();
        assert_eq!(flattened.as_slice(), schedule.specs());
        let specs: Vec<_> = schedule
            .specs()
            .iter()
            .map(|spec| {
                json!({ "len": spec.len, "is_zk": spec.is_zk, "log_msg_len": spec.log_msg_len() })
            })
            .collect();
        let rounds: Vec<_> = schedule
            .rounds()
            .map(|round| {
                round
                    .iter()
                    .map(|spec| {
                        json!({ "len": spec.len, "is_zk": spec.is_zk, "log_msg_len": spec.log_msg_len() })
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(rounds.len(), schedule.n_rounds());
        assert_eq!(compiler.layouts().len(), schedule.n_rounds());
        let mut masked_rounds = 0;
        let layouts: Vec<_> = compiler
            .layouts()
            .iter()
            .map(|layout| {
                if layout.is_zk {
                    masked_rounds += 1;
                    assert_eq!(layout.pad_len, expected_pad);
                }
                let pad = layout.pad();
                json!({
                    "log_len": layout.log_len,
                    "is_zk": layout.is_zk,
                    "block_offsets": layout.block_offsets,
                    "pad_len": layout.pad_len,
                    "pad_range": { "start": pad.start, "end_exclusive": pad.end },
                })
            })
            .collect();
        assert!(masked_rounds > 0);
        let fri = compiler.fri_params();
        assert_eq!(fri.n_test_queries(), expected_queries);
        assert_eq!(fri.input_oracles().len(), layouts.len());
        let input_oracles: Vec<_> = fri
            .input_oracles()
            .iter()
            .map(|oracle| {
                json!({
                    "log_lift": oracle.log_lift,
                    "log_early_batch_size": oracle.log_early_batch_size,
                    "log_later_batch_size": oracle.log_later_batch_size,
                    "log_batch_size": oracle.log_batch_size(),
                })
            })
            .collect();
        let serialization_error = SerializeBytes::serialize(&verifier, Vec::new())
            .expect_err("candidate verifier serialization must remain disabled");
        let profile_name = match profile {
            Profile::Ed25519Seed => "ed25519-seed",
            Profile::Slip10Seed => "slip10-seed",
        };
        let report = json!({
            "scope": "fixed-instance structural configuration provenance",
            "profile": profile_name,
            "path": path.map(|path| json!({ "account": path.account, "change": path.change })),
            "engine_id": crate::ENGINE,
            "configuration": {
                "id": config.id(),
                "constant_propagation": false,
                "query_target_bits": target,
                "log_inv_rate": 3,
                "outer_field_bits": crate::FIELD_BITS,
                "hash_output_bits": crate::HASH_BITS,
            },
            "inner_constraint_system": {
                "fingerprint_sha256": hex::encode(fingerprint),
                "serialization_version": ConstraintSystem::SERIALIZATION_VERSION,
                "fingerprint_scope": "inner ConstraintSystem v10 serialization only; not a full verifier key or protocol identity",
                "counts": inner,
            },
            "public_context_independence": {
                "canonical_address_hex": hex::encode(canonical.address),
                "canonical_destination_hex": hex::encode(canonical.destination),
                "canonical_blockhash_hex": hex::encode(canonical.blockhash),
                "changed_address_hex": hex::encode(changed_context.address),
                "changed_destination_hex": hex::encode(changed_context.destination),
                "changed_blockhash_hex": hex::encode(changed_context.blockhash),
                "same_inner_fingerprint": true,
                "witness_created_or_validated": false,
            },
            "outer_constraint_system": {
                "padded_mul_constraints": padded_mul_count,
                "padded_mul_constraints_unit": format!("GF(2^{}) multiplication constraints", crate::FIELD_BITS),
                "padded_mul_constraints_log2": padded_mul_log2,
                "original_unpadded_mul_constraints": null,
                "original_unpadded_count_availability": "unavailable through public getters",
                "constants": outer.constants().len(),
                "n_public": outer.n_public(),
                "n_inout": outer.n_inout(),
                "n_precommit": outer.n_precommit(),
                "n_private": outer.n_private(),
                "segment_units": format!("GF(2^{}) field elements", crate::FIELD_BITS),
                "log_public": outer.log_public(),
                "precommit_len_with_blinding": outer.precommit_len(),
                "precommit_padded_size": outer.precommit_size(),
                "log_precommit": outer.log_precommit(),
                "private_len_with_blinding": outer.private_len(),
                "private_padded_size": outer.private_size(),
                "log_private": outer.log_private(),
                "blinding_dummy_constraints_per_committed_segment": outer.blinding_info().n_dummy_constraints,
                "blinding_info_debug": format!("{:?}", outer.blinding_info()),
                "mask_dims": outer.mask_dims(),
            },
            "oracle_schedule": {
                "spec_units": format!("GF(2^{}) field elements", crate::FIELD_BITS),
                "specs": specs,
                "rounds": rounds,
                "n_rounds": schedule.n_rounds(),
                "flattened_rounds_cover_all_specs": true,
            },
            "compiled_layouts": layouts,
            "fri_geometry": {
                "input_oracles": input_oracles,
                "fold_arities": fri.fold_arities(),
                "rs_log_dim": fri.rs_code().log_dim(),
                "rs_log_len": fri.rs_code().log_len(),
                "rs_log_inv_rate": fri.rs_code().log_inv_rate(),
                "max_log_domain_size": compiler.max_log_domain_size(),
                "log_msg_len": fri.log_msg_len(),
                "log_len": fri.log_len(),
                "log_batch_size": fri.log_batch_size(),
                "index_bits": fri.index_bits(),
                "n_fold_rounds": fri.n_fold_rounds(),
                "n_oracles": fri.n_oracles(),
                "n_final_challenges": fri.n_final_challenges(),
                "actual_queries": fri.n_test_queries(),
            },
            "checks": {
                "padded_outer_mul_count_nonzero_power_of_two": true,
                "actual_queries_equal_expected": expected_queries,
                "every_masked_pad_equals_expected": expected_pad,
                "masked_rounds": masked_rounds,
                "verifier_serialization": "refused",
                "verifier_serialization_error": format!("{serialization_error:?}"),
                "proofs_generated": 0,
            },
        });
        println!("fixed_instance_identity_json={report}");
    }
}
