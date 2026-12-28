//! Functional identity, fail-closed integration and setup-only layout checks.
#[path = "recovery_conformance_tests.rs"]
mod recovery_conformance;

use super::*;
use binius_verifier::transcript::fiat_shamir::Challenger;
use bytes::{Buf, BufMut};

fn control_statement(profile: Profile) -> Statement {
    Statement {
        profile,
        path: (profile == Profile::Slip10Seed).then_some(Path {
            account: 0,
            change: 0,
        }),
        address: [0; 32],
        destination: [0x11; 32],
        blockhash: [0x22; 32],
    }
}

#[test]
fn published_engine_rejects_retained_engine_artifact() {
    let config = CandidateConfig::new(false, 128, 3).unwrap();
    assert!(config.id().starts_with("binius-configurable-padstream-v1-"));
    assert_eq!(
        ENGINE,
        0x42494740
            | ((cfg!(feature = "proof-gf256") as u32) << 1)
            | (cfg!(feature = "proof-sha384") as u32)
    );
    let artifact = Artifact {
        config,
        statement: control_statement(Profile::Ed25519Seed),
        proof: vec![],
    };
    let mut encoded = artifact.encode().unwrap();
    assert!(Artifact::decode(&encoded).is_ok());
    let engine_offset = 3 + b"SHORSTOP-RECOVERY\0".len() + 4;
    assert_eq!(
        &encoded[engine_offset..engine_offset + 4],
        &ENGINE.to_le_bytes()
    );
    encoded[engine_offset..engine_offset + 4].copy_from_slice(&0x42494332u32.to_le_bytes());
    assert_eq!(
        Artifact::decode(&encoded).unwrap_err().to_string(),
        "artifact engine"
    );
}

#[test]
fn successful_backend_result_cannot_bypass_stream_error() {
    let mut challenger = ActiveChallenger::default();
    let status = challenger.status();
    challenger.observer().put_slice(b"functional status check");
    challenger
        .sampler()
        .advance(counter_stream::MAX_STREAM_BYTES + 1);
    let accepted: Result<()> = checked_stream_result(Ok::<_, anyhow::Error>(()), &status);
    assert!(accepted.is_err());
    assert!(status.error().is_some());

    let clean = ActiveChallenger::default().status();
    assert!(checked_stream_result(Ok::<_, anyhow::Error>(17), &clean).is_ok());
    assert!(
        checked_stream_result::<(), _>(Err(anyhow::anyhow!("backend rejected")), &clean).is_err()
    );
}

fn challenger_with_unconsumed_chunk() -> (ActiveChallenger, StreamStatus) {
    let mut challenger = ActiveChallenger::default();
    challenger.observer().put_slice(b"finalize ordering test");
    let _ = challenger.sampler().chunk();
    let status = challenger.status();
    (challenger, status)
}

#[test]
fn prover_finalize_drop_errors_are_visible_before_api_emission() {
    let (challenger, status) = challenger_with_unconsumed_chunk();
    let mut transcript = ProverTranscript::new(challenger);
    transcript
        .message()
        .write_slice(b"last positive observation");
    checked_stream_result(Ok::<_, anyhow::Error>(()), &status).unwrap();
    let _unreturned_bytes = transcript.finalize();
    assert_eq!(
        status.error(),
        Some(counter_stream::StreamError::UnconsumedRead)
    );
    assert!(status.check().is_err());
}

#[test]
fn verifier_finalize_drop_errors_are_visible_before_api_acceptance() {
    let (challenger, status) = challenger_with_unconsumed_chunk();
    let mut transcript = VerifierTranscript::new(challenger, vec![0x55]);
    let mut observed = [0];
    transcript.message().read_bytes(&mut observed).unwrap();
    assert_eq!(observed, [0x55]);
    checked_stream_result(Ok::<_, anyhow::Error>(()), &status).unwrap();
    transcript.finalize().unwrap();
    assert_eq!(
        status.error(),
        Some(counter_stream::StreamError::UnconsumedRead)
    );
    assert!(status.check().is_err());
}

#[test]
fn upstream_proof_dump_is_refused_before_proving() {
    const CHILD: &str = "SHORSTOP_TEST_DUMP_REFUSAL";
    if std::env::var_os(CHILD).is_some() {
        let result = prove_with_config(
            control_statement(Profile::Ed25519Seed),
            &[],
            CandidateConfig::new(false, 128, 3).unwrap(),
        );
        assert_eq!(
            result.unwrap_err().to_string(),
            "external proof dumping is disabled for this candidate"
        );
        return;
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dump = std::env::temp_dir().join(format!(
        "shorstop-refused-dump-{}-{nonce}.bin",
        std::process::id()
    ));
    assert!(!dump.exists());
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "published_candidate_tests::upstream_proof_dump_is_refused_before_proving",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env("BINIUS_DUMP_PROOF", &dump)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dump.exists());
}

#[test]
#[ignore = "setup-only two-profile geometry check; run explicitly and serially"]
fn published_controls_have_extra_pad_and_unchanged_queries() {
    let config = CandidateConfig::new(false, 128, 3).unwrap();
    assert_eq!(config.expected_query_count(), 155);
    for profile in [Profile::Ed25519Seed, Profile::Slip10Seed] {
        println!("published_layout_profile={profile:?}");
        let statement = control_statement(profile);
        let relation = build_with_config(&statement, config).unwrap();
        report_circuit(&relation.circuit);
        let verifier = config.setup(&relation.circuit).unwrap();
        let compiler = verifier.basefold_compiler();
        assert_eq!(compiler.fri_params().n_test_queries(), 155);
        assert!(compiler.layouts().iter().any(|layout| layout.is_zk));
        for layout in compiler.layouts() {
            assert_eq!(layout.pad_len, if layout.is_zk { 156 } else { 0 });
        }
    }
}

#[test]
#[ignore = "tiny backend functional roundtrip; no recovery proof or performance measurement"]
fn published_toy_backend_roundtrip_and_context_rejection() -> Result<()> {
    ensure!(
        std::env::var_os("BINIUS_DUMP_PROOF").is_none(),
        "toy test requires proof dumping disabled"
    );
    let builder = CircuitBuilder::new();
    let x = [builder.add_witness(), builder.add_witness()];
    let y = [builder.add_inout(), builder.add_inout()];
    for i in 0..2 {
        builder.assert_eq(format!("double_{i}"), builder.shl(x[i], 1), y[i]);
    }
    let circuit = builder.build();
    let mut filler = circuit.new_witness_filler();
    for (wire, value) in [(x[0], 3), (x[1], 5), (y[0], 6), (y[1], 10)] {
        filler[wire] = Word::from_u64(value);
    }
    circuit
        .populate_wire_witness(&mut filler)
        .map_err(|e| anyhow::anyhow!("toy populate: {e:?}"))?;
    let witness = filler.into_value_vec();
    circuit
        .constraint_system()
        .verify(&witness)
        .map_err(|e| anyhow::anyhow!("toy constraints: {e:?}"))?;
    assert_eq!(witness.inout(), &[Word::from_u64(6), Word::from_u64(10)]);
    let config = CandidateConfig::new(false, 128, 3)?;
    let verifier = config.setup(&circuit)?;
    let prover = ZKProver::<ActivePacked, ActiveHashSuite>::setup(&verifier)?;
    let message = b"published-counter-stream-toy-functional-v1";
    let challenger = ActiveChallenger::default();
    let prover_status = challenger.status();
    let mut transcript = ProverTranscript::new(challenger);
    let result = prover.prove_sig(&witness, message, rand::rng(), &mut transcript);
    checked_stream_result(result, &prover_status)?;
    let proof = transcript.finalize();
    prover_status.check()?;

    let verify_toy = |inouts: &[Word], message: &[u8], proof: Vec<u8>| -> Result<()> {
        let challenger = ActiveChallenger::default();
        let status = challenger.status();
        let mut transcript = VerifierTranscript::new(challenger, proof);
        let result = verifier.verify_sig(inouts, message, &mut transcript);
        checked_stream_result(result, &status)?;
        transcript.finalize()?;
        status.check()?;
        Ok(())
    };
    verify_toy(witness.inout(), message, proof.clone())?;
    assert!(verify_toy(witness.inout(), b"different context", proof.clone()).is_err());
    assert!(
        verify_toy(
            &[Word::from_u64(7), Word::from_u64(10)],
            message,
            proof.clone()
        )
        .is_err()
    );
    let mut trailing = proof;
    trailing.push(0x55);
    assert!(verify_toy(witness.inout(), message, trailing).is_err());
    Ok(())
}
