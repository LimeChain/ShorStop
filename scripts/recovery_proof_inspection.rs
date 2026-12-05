//! Benchmark-only diagnostics for the pinned Plonky3 62b2503 proof format.
//! Sizes are postcard encodings, including vector lengths and option tags.
//! This module never accepts preprocessing supplied by a proof.

use std::time::Instant;

use p3_batch_stark::{verify_batch, BatchProof};
use serde::Serialize;

use crate::bip39_to_solana::build_public_prover_data;
use crate::recovery_profiles::{self, RecoveryArtifact, RecoveryProfile, VerifiedRecovery};
use crate::{make_config, Cfg};

fn size<T: Serialize + ?Sized>(value: &T) -> usize {
    postcard::serialize_with_flavor(value, postcard::ser_flavors::Size::default())
        .expect("measure postcard serialization")
}

fn component<T: Serialize + ?Sized>(name: &str, value: &T) -> usize {
    let bytes = size(value);
    println!("serialized_bytes_{name}={bytes}");
    bytes
}

fn reconcile(name: &str, sum: usize, total: usize) {
    assert_eq!(sum, total, "postcard component accounting: {name}");
    println!("serialized_bytes_{name}_total={total}");
    println!("serialized_bytes_{name}_reconciled=true");
}

/// Verify using the same canonical helpers as the public API, with separate timings.
/// The caller selects the required statement before any artifact bytes are read.
pub(super) fn inspect(
    bytes: &[u8],
    required: RecoveryProfile,
    cached_repeats: usize,
) -> VerifiedRecovery {
    assert!(
        cached_repeats <= 100,
        "at most 100 cached verification repeats"
    );
    let required_tag = match required {
        RecoveryProfile::Slip10Seed => recovery_profiles::SLIP10_SEED_PROFILE_TAG,
        RecoveryProfile::Ed25519Seed => recovery_profiles::ED25519_SEED_PROFILE_TAG,
        RecoveryProfile::Ed25519SeedCompact => recovery_profiles::ED25519_SEED_COMPACT_PROFILE_TAG,
    };
    let start = Instant::now();
    let (artifact, trailing): (RecoveryArtifact, _) =
        postcard::take_from_bytes(bytes).expect("decode recovery artifact");
    assert!(trailing.is_empty(), "trailing artifact data");
    assert_eq!(artifact.magic, recovery_profiles::ARTIFACT_MAGIC);
    assert_eq!(artifact.format_version, recovery_profiles::FORMAT_VERSION);
    assert_eq!(artifact.engine_profile, recovery_profiles::ENGINE_PROFILE);
    assert_eq!(artifact.profile_tag, required_tag);
    assert_eq!(
        artifact.path.is_some(),
        required == RecoveryProfile::Slip10Seed
    );
    if let Some(path) = artifact.path {
        assert!(path.account < 0x8000_0000 && path.change < 0x8000_0000);
    }
    let artifact_decode_seconds = start.elapsed().as_secs_f64();

    let start = Instant::now();
    let (proof, trailing): (BatchProof<Cfg>, _) =
        postcard::take_from_bytes(&artifact.proof_bytes).expect("decode native proof");
    assert!(trailing.is_empty(), "trailing proof data");
    let proof_decode_seconds = start.elapsed().as_secs_f64();

    let start = Instant::now();
    let pvs = recovery_profiles::public_values(
        required,
        artifact.path,
        &artifact.address,
        &artifact.destination,
        &artifact.blockhash,
    )
    .expect("construct public values");
    let public_values_seconds = start.elapsed().as_secs_f64();

    let start = Instant::now();
    // Neither the AIR selection nor these heights comes from the decoded proof.
    let airs = recovery_profiles::profile_airs(required);
    let heights = recovery_profiles::profile_heights(required).expect("canonical profile heights");
    let common = build_public_prover_data(&airs, &heights)
        .expect("canonical public setup")
        .common;
    let config = make_config();
    let trusted_setup_seconds = start.elapsed().as_secs_f64();

    let start = Instant::now();
    verify_batch(&config, &airs, &proof, &pvs, &common).expect("diagnostic verify_batch");
    let verify_batch_seconds = start.elapsed().as_secs_f64();
    println!("diagnostic_scope=separate_decode+canonical_setup+verify_batch");
    println!("artifact_decode_seconds={artifact_decode_seconds:.9}");
    println!("proof_decode_seconds={proof_decode_seconds:.9}");
    println!("public_values_seconds={public_values_seconds:.9}");
    println!("trusted_setup_seconds={trusted_setup_seconds:.9}");
    println!("verify_batch_seconds={verify_batch_seconds:.9}");
    // verify_batch initialises a fresh transcript challenger on each call.
    // Only canonical immutable setup and the decoded proof are reused here.
    for repeat in 0..cached_repeats {
        let start = Instant::now();
        verify_batch(&config, &airs, &proof, &pvs, &common)
            .expect("cached diagnostic verify_batch");
        println!(
            "cached_verify_batch_seconds_{repeat}={:.9}",
            start.elapsed().as_secs_f64()
        );
    }
    println!("cached_verify_repeats={cached_repeats}");

    // Keep diagnostic serialization and logging outside all verifier stage timers.
    inspect_sizes(bytes, &artifact, &proof);
    VerifiedRecovery {
        address: artifact.address,
        destination: artifact.destination,
        blockhash: artifact.blockhash,
        profile: required,
        path: artifact.path,
    }
}

fn inspect_sizes(bytes: &[u8], artifact: &RecoveryArtifact, proof: &BatchProof<Cfg>) {
    let header = component("artifact_magic", &artifact.magic)
        + component("artifact_format_version", &artifact.format_version)
        + component("artifact_engine_profile", &artifact.engine_profile)
        + component("artifact_profile_tag", &artifact.profile_tag)
        + component("artifact_path", &artifact.path)
        + component("artifact_address", &artifact.address)
        + component("artifact_destination", &artifact.destination)
        + component("artifact_blockhash", &artifact.blockhash);
    let proof_vector = component("artifact_proof_vector", &artifact.proof_bytes);
    println!(
        "serialized_bytes_artifact_proof_length_prefix={}",
        proof_vector - artifact.proof_bytes.len()
    );
    reconcile("artifact", header + proof_vector, bytes.len());

    let total = component("proof_commitments", &proof.commitments)
        + component("proof_opened_values", &proof.opened_values)
        + component("proof_opening_proof", &proof.opening_proof)
        + component("proof_lookup_terminals", &proof.lookup_terminals)
        + component("proof_degree_bits", &proof.degree_bits)
        + component("proof_lookup_pow_witness", &proof.lookup_pow_witness)
        + component("proof_ood_pow_witness", &proof.ood_pow_witness);
    reconcile("proof", total, artifact.proof_bytes.len());

    let mut opened = size(&proof.opened_values.instances.len());
    println!("serialized_bytes_ood_instance_length_prefix={opened}");
    for (i, instance) in proof.opened_values.instances.iter().enumerate() {
        let base = &instance.base_opened_values;
        // OpenedValues serializes preprocessing as two flat Option<Row> fields.
        let sum = component(&format!("ood_{i}_trace_local"), &base.trace_local)
            + component(&format!("ood_{i}_trace_next"), &base.trace_next)
            + component(
                &format!("ood_{i}_preprocessed_local"),
                &base.preprocessed_local(),
            )
            + component(
                &format!("ood_{i}_preprocessed_next"),
                &base.preprocessed_next(),
            )
            + component(&format!("ood_{i}_quotient_chunks"), &base.quotient_chunks)
            + component(&format!("ood_{i}_random"), &base.random)
            + component(
                &format!("ood_{i}_permutation_local"),
                &instance.permutation_local,
            )
            + component(
                &format!("ood_{i}_permutation_next"),
                &instance.permutation_next,
            );
        reconcile(&format!("ood_{i}"), sum, size(instance));
        opened += sum;
    }
    reconcile("ood", opened, size(&proof.opened_values));

    let (random_openings, fri) = &proof.opening_proof;
    let hiding = component("pcs_hiding_random_openings", random_openings);
    let fri_total = component("fri_batch_pow_witness", &fri.batch_pow_witness)
        + component("fri_commit_phase_commits", &fri.commit_phase_commits)
        + component("fri_commit_pow_witnesses", &fri.commit_pow_witnesses)
        + component("fri_input_openings", &fri.input_openings)
        + component("fri_commit_phase_openings", &fri.commit_phase_openings)
        + component("fri_final_poly", &fri.final_poly)
        + component("fri_query_pow_witness", &fri.query_pow_witness);
    reconcile("fri", fri_total, size(fri));
    reconcile("pcs", hiding + fri_total, size(&proof.opening_proof));

    let mut inputs = size(&fri.input_openings.len());
    println!("serialized_bytes_fri_input_batch_length_prefix={inputs}");
    for (batch, opening) in fri.input_openings.iter().enumerate() {
        let values = component(
            &format!("fri_input_{batch}_opened_values"),
            &opening.opened_values,
        );
        let salts = component(
            &format!("fri_input_{batch}_salts"),
            &opening.opening_proof.0,
        );
        let paths = component(
            &format!("fri_input_{batch}_merkle_paths"),
            &opening.opening_proof.1,
        );
        reconcile(
            &format!("fri_input_{batch}"),
            values + salts + paths,
            size(opening),
        );
        inputs += values + salts + paths;

        // Attribute row encodings to matrices, keeping all enclosing vector prefixes explicit.
        let mut prefixes = size(&opening.opened_values.len());
        let matrices = opening.opened_values.first().map_or(0, Vec::len);
        let mut matrix_bytes = vec![0; matrices];
        for query in &opening.opened_values {
            assert_eq!(
                query.len(),
                matrices,
                "input matrix count differs between queries"
            );
            prefixes += size(&query.len());
            for (matrix, row) in query.iter().enumerate() {
                matrix_bytes[matrix] += size(row);
            }
        }
        println!("serialized_bytes_fri_input_{batch}_row_container_prefixes={prefixes}");
        for (matrix, count) in matrix_bytes.iter().enumerate() {
            println!("serialized_bytes_fri_input_{batch}_matrix_{matrix}_rows={count}");
        }
        reconcile(
            &format!("fri_input_{batch}_rows"),
            prefixes + matrix_bytes.iter().sum::<usize>(),
            values,
        );
    }
    reconcile("fri_inputs", inputs, size(&fri.input_openings));

    let mut phases = size(&fri.commit_phase_openings.len());
    println!("serialized_bytes_fri_phase_length_prefix={phases}");
    for (phase, opening) in fri.commit_phase_openings.iter().enumerate() {
        let siblings = component(
            &format!("fri_phase_{phase}_sibling_values"),
            &opening.sibling_values,
        );
        let salts = component(
            &format!("fri_phase_{phase}_salts"),
            &opening.opening_proof.0,
        );
        let paths = component(
            &format!("fri_phase_{phase}_merkle_paths"),
            &opening.opening_proof.1,
        );
        reconcile(
            &format!("fri_phase_{phase}"),
            siblings + salts + paths,
            size(opening),
        );
        phases += siblings + salts + paths;
    }
    reconcile("fri_phases", phases, size(&fri.commit_phase_openings));
    println!("serialized_size_method=postcard_size_flavor_including_container_prefixes");
}
