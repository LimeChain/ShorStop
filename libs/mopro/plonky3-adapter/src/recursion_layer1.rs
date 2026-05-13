//! Layer-1 recursion spike: build a circuit that verifies our existing
//! `bip39_to_solana` batch-stark proof, then prove that circuit with
//! `p3-circuit-prover`'s `BatchStarkProver`.
//!
//! Pattern mirrors `references/plonky3-recursion/recursion/tests/fibonacci_batch_stark_prover_zk.rs::test_batch_verifier_zk_hiding_fri`:
//! upstream base proof in → low-level `BatchStarkVerifierInputsBuilder::allocate`
//! + `verify_batch_circuit` → run circuit → outer-prove via `BatchStarkProver`.
//!
//! The outer config uses non-hiding `TwoAdicFriPcs` because the inner
//! proof's randomized commitments / opened values are already random
//! given the witness (eprint 2024/1037 Lemma 3), so the outer layer
//! does not need to be ZK.

#![cfg(test)]

use std::fs;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Instant;

use p3_circuit::ops::{generate_poseidon2_trace, generate_recompose_trace, NpoTypeId};
use p3_circuit::{AluOpKind, Circuit, CircuitBuilder, Op, WitnessId};
use p3_circuit_prover::batch_stark_prover::{
    poseidon2_air_builders, recompose_air_builders, BatchStarkProver,
};
use p3_circuit_prover::common::{NpoPreprocessor, get_airs_and_degrees_with_prep};
use p3_circuit_prover::{
    CircuitProverData, ConstraintProfile, Poseidon2Preprocessor, RecomposePreprocessor,
    TablePacking,
};
use p3_batch_stark::ProverData;
use p3_fri::TwoAdicFriPcs;
use p3_lookup::logup::LogUpGadget;
use p3_poseidon2_circuit_air::BabyBearD4Width16;
use p3_recursion::pcs::set_fri_mmcs_private_data;
use p3_recursion::pcs::{
    FriVerifierParams, HidingFriProofTargets, InputProofTargets, MerkleCapTargets,
    RecExtensionValMmcs, RecValMmcs, Witness,
};
use p3_recursion::{
    BatchStarkVerifierInputsBuilder, Poseidon2Config, verify_batch_circuit,
};
use p3_uni_stark::StarkConfig;

use crate::{
    Cfg, Challenge, ChallengeMmcs, Challenger, Dft, FieldHash, MyCompress, Perm, Val, ValMmcs,
    COMMIT_POW_BITS, LOG_BLOWUP, LOG_FINAL_POLY_LEN, MAX_LOG_ARITY, QUERY_POW_BITS,
};

/// Outer (recursive-layer) config: non-hiding FRI. The layer-1 proof
/// commits to verifier-circuit traces (Poseidon2 + ALU + recompose)
/// whose inputs include the inner proof's randomized commitments and
/// opened values. Those are already uniformly random in the inner
/// witness, so no second mask is needed.
type OuterPcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
type OuterCfg = StarkConfig<OuterPcs, Challenge, Challenger>;

// Recursion-side target types — same shape as `recursion_type_check.rs`.
type RecMmcs = RecValMmcs<Val, 8, FieldHash, MyCompress>;
type ExtMmcs = RecExtensionValMmcs<Val, Challenge, 8, RecMmcs>;
type InputProof = InputProofTargets<Val, Challenge, RecMmcs>;
type OpeningProof = HidingFriProofTargets<Val, Challenge, ExtMmcs, InputProof, Witness<Val>>;
type Comm = MerkleCapTargets<Val, 8>;

const POSEIDON2_WIDTH: usize = 16;
const POSEIDON2_RATE: usize = 8;
const EXTENSION_DEGREE: usize = 4;
const POSEIDON2_CFG: Poseidon2Config = Poseidon2Config::BabyBearD4Width16;

fn artifact_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../benchmarks/proofs")
        .join(format!("{name}.proof.bin"))
}

fn write_artifact(name: &str, bytes: &[u8]) {
    let path = artifact_path(name);
    fs::create_dir_all(path.parent().unwrap()).expect("create proofs dir");
    fs::write(&path, bytes).expect("write artifact");
    eprintln!("[layer1] wrote {} bytes -> {}", bytes.len(), path.display());
}

// Outer FRI config: deliberately weaker than inner. The outer proof commits
// to verifier-circuit traces whose inputs are already random (eprint 2024/1037
// Lemma 3), so no second mask is needed. Soundness still matters, but we use
// permissive params for an exploratory size/cost run; tighten later.
const OUTER_LOG_BLOWUP: usize = 1;
const OUTER_NUM_QUERIES: usize = 16;
const OUTER_QUERY_POW_BITS: usize = 0;

fn make_outer_config() -> OuterCfg {
    use p3_baby_bear::default_babybear_poseidon2_16;
    use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};

    let perm = default_babybear_poseidon2_16();
    let field_hash = PaddingFreeSponge::<Perm, 16, 8, 8>::new(perm.clone());
    let compress = TruncatedPermutation::<Perm, 2, 8, 16>::new(perm.clone());
    let val_mmcs = ValMmcs::new(field_hash, compress, 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let fri_params = p3_fri::FriParameters {
        log_blowup: OUTER_LOG_BLOWUP,
        log_final_poly_len: LOG_FINAL_POLY_LEN,
        max_log_arity: MAX_LOG_ARITY,
        num_queries: OUTER_NUM_QUERIES,
        commit_proof_of_work_bits: COMMIT_POW_BITS,
        query_proof_of_work_bits: OUTER_QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    };
    let pcs = OuterPcs::new(dft, val_mmcs, fri_params);
    let challenger = Challenger::new(perm);
    OuterCfg::new(pcs, challenger)
}

fn inner_fri_verifier_params() -> FriVerifierParams {
    FriVerifierParams::with_mmcs(
        LOG_BLOWUP,
        LOG_FINAL_POLY_LEN,
        COMMIT_POW_BITS,
        QUERY_POW_BITS,
        POSEIDON2_CFG,
    )
}

#[test]
#[ignore]
fn bip39_layer1_recursion_spike() {
    use p3_baby_bear::default_babybear_poseidon2_16;

    let total = Instant::now();

    // ── Step 1: Load inner proof artifact ────────────────────────────────
    let inner_artifact_path = artifact_path("bip39_to_solana");
    let inner_bytes = fs::read(&inner_artifact_path).unwrap_or_else(|e| {
        panic!(
            "no inner artifact at {} ({}). Run `bench_split::bip39_to_solana_split_prove` first.",
            inner_artifact_path.display(),
            e
        )
    });
    let (inner_proof, inner_airs, inner_common, inner_public_values) =
        crate::bip39_to_solana::decode_artifact_for_verification(&inner_bytes);
    eprintln!(
        "[layer1] inner proof loaded: {} bytes, {} AIRs",
        inner_bytes.len(),
        inner_airs.len()
    );
    for (i, inst) in inner_proof.opened_values.instances.iter().enumerate() {
        let v = &inst.base_opened_values;
        let pl = v.preprocessed_local.as_ref().map_or(0, |x| x.len());
        let pn = v.preprocessed_next.as_ref().map_or(0, |x| x.len());
        let tl = v.trace_local.len();
        let tn = v.trace_next.as_ref().map_or(0, |x| x.len());
        eprintln!(
            "[layer1] instance {i}: trace l/n = {tl}/{tn}, preprocessed l/n = {pl}/{pn}"
        );
    }

    // ── Step 2: Build the recursive verification circuit ────────────────
    let t_build = Instant::now();
    let perm = default_babybear_poseidon2_16();
    let inner_cfg = crate::make_config();
    let fri_params = inner_fri_verifier_params();

    let mut circuit_builder = CircuitBuilder::<Challenge>::new();
    circuit_builder.enable_poseidon2_perm::<BabyBearD4Width16, _>(
        generate_poseidon2_trace::<Challenge, BabyBearD4Width16>,
        perm.clone(),
    );
    circuit_builder.enable_recompose::<Val>(generate_recompose_trace::<Val, Challenge>);

    let air_public_counts: Vec<usize> = inner_public_values.iter().map(|pv| pv.len()).collect();
    let verifier_inputs = BatchStarkVerifierInputsBuilder::<Cfg, Comm, OpeningProof>::allocate(
        &mut circuit_builder,
        &inner_proof,
        &inner_common,
        &air_public_counts,
    );

    let lookup_gadget = LogUpGadget::new();
    let mmcs_op_ids =
        verify_batch_circuit::<_, _, _, _, _, _, _, POSEIDON2_WIDTH, POSEIDON2_RATE>(
            &inner_cfg,
            &inner_airs,
            &mut circuit_builder,
            &verifier_inputs.proof_targets,
            &verifier_inputs.air_public_targets,
            &fri_params,
            &verifier_inputs.common_data,
            &lookup_gadget,
            POSEIDON2_CFG,
        )
        .expect("verify_batch_circuit failed to wire constraints");

    let verification_circuit = circuit_builder.build().expect("circuit build failed");
    eprintln!(
        "[layer1] verifier circuit built in {:.2} s (witness slots: {}, public: {}, private: {})",
        t_build.elapsed().as_secs_f64(),
        verification_circuit.witness_count,
        verification_circuit.public_flat_len,
        verification_circuit.private_flat_len,
    );

    // ── Step 3: Run the verification circuit ────────────────────────────
    let t_run = Instant::now();
    let (public_inputs, private_inputs) =
        verifier_inputs.pack_values(&inner_public_values, &inner_proof, &inner_common);
    eprintln!(
        "[layer1] packed inputs: public {} (need {}), private {} (need {})",
        public_inputs.len(),
        verification_circuit.public_flat_len,
        private_inputs.len(),
        verification_circuit.private_flat_len,
    );
    eprintln!("[layer1] mmcs op count: {}", mmcs_op_ids.len());
    assert_eq!(public_inputs.len(), verification_circuit.public_flat_len);

    let mut runner = verification_circuit.runner();
    runner.set_public_inputs(&public_inputs).unwrap();
    runner.set_private_inputs(&private_inputs).unwrap();

    if !mmcs_op_ids.is_empty() {
        // HidingFriPcs::Proof = (random_opened_values, inner_fri_proof);
        // pass the inner FriProof part to the MMCS-private-data setter.
        set_fri_mmcs_private_data::<Val, Challenge, ChallengeMmcs, ValMmcs, FieldHash, MyCompress, 8>(
            &mut runner,
            &mmcs_op_ids,
            &inner_proof.opening_proof.1,
        )
        .expect("set_fri_mmcs_private_data failed");
    }

    let verification_traces = match runner.run() {
        Ok(t) => t,
        Err(e) => {
            if let Some(missing_widx) = extract_missing_widx(&format!("{e:?}")) {
                eprintln!("[layer1] runner.run failed with WitnessNotSet({missing_widx})");
                diagnose_unset_witness(&verification_circuit, WitnessId(missing_widx));
            }
            panic!("runner.run failed: {e:?}");
        }
    };
    eprintln!("[layer1] verifier circuit ran in {:.2} s", t_run.elapsed().as_secs_f64());

    // ── Step 4: Outer-prove the verification circuit ────────────────────
    let t_outer = Instant::now();
    let t_step = Instant::now();
    let outer_cfg = make_outer_config();
    eprintln!("[layer1.outer] make_outer_config in {:.2} s", t_step.elapsed().as_secs_f64());

    let t_step = Instant::now();
    // Maximally aggressive packing on 16 GB-laptop: lanes=64 on ALU + NPO lane
    // overrides for Recompose/Poseidon2 to shrink the dominant 2^22 AIRs.
    // Packing is a layout choice on the outer prover; inner FRI security is
    // untouched.
    let outer_packing = TablePacking::new(1, 128)
        .with_horner_pack_k(8)
        .with_npo_lanes(NpoTypeId::recompose(), 4)
        .with_npo_lanes(NpoTypeId::recompose_with_coeff_lookups(), 4);
    let npo_prep: Vec<Box<dyn NpoPreprocessor<Val>>> = vec![
        Box::new(Poseidon2Preprocessor),
        Box::new(RecomposePreprocessor::default()),
    ];
    let mut air_builders = poseidon2_air_builders::<_, EXTENSION_DEGREE>();
    air_builders.extend(recompose_air_builders(1, false));
    eprintln!("[layer1.outer] setup preps + builders in {:.2} s", t_step.elapsed().as_secs_f64());

    let t_step = Instant::now();
    let (airs_degrees, primitive_columns, non_primitive_columns) =
        get_airs_and_degrees_with_prep::<OuterCfg, _, EXTENSION_DEGREE>(
            &verification_circuit,
            &outer_packing,
            &npo_prep,
            &air_builders,
            ConstraintProfile::Standard,
        )
        .expect("get_airs_and_degrees_with_prep failed");
    let (mut outer_airs, outer_degrees): (Vec<_>, Vec<usize>) = airs_degrees.into_iter().unzip();
    eprintln!(
        "[layer1.outer] get_airs_and_degrees in {:.2} s ({} AIRs, degrees: {:?})",
        t_step.elapsed().as_secs_f64(),
        outer_airs.len(),
        outer_degrees,
    );

    let t_step = Instant::now();
    let outer_prover_data =
        ProverData::from_airs_and_degrees(&outer_cfg, &mut outer_airs, &outer_degrees);
    let outer_circuit_prover_data = Rc::new(CircuitProverData::new(
        outer_prover_data,
        primitive_columns,
        non_primitive_columns,
    ));
    eprintln!("[layer1.outer] ProverData::from_airs_and_degrees in {:.2} s", t_step.elapsed().as_secs_f64());

    let mut outer_prover =
        BatchStarkProver::new(outer_cfg).with_table_packing(outer_packing.clone());
    outer_prover.register_poseidon2_table::<EXTENSION_DEGREE>(POSEIDON2_CFG);
    outer_prover.register_recompose_table::<EXTENSION_DEGREE>(false);

    let t_step = Instant::now();
    let outer_proof = outer_prover
        .prove_all_tables(&verification_traces, &outer_circuit_prover_data)
        .expect("outer prove_all_tables failed");
    eprintln!("[layer1.outer] prove_all_tables in {:.2} s", t_step.elapsed().as_secs_f64());
    let outer_prove_ms = t_outer.elapsed().as_secs_f64() * 1000.0;

    // ── Step 5: Verify the outer proof ──────────────────────────────────
    let t_verify = Instant::now();
    outer_prover
        .verify_all_tables(&outer_proof)
        .expect("outer verify_all_tables failed");
    let outer_verify_ms = t_verify.elapsed().as_secs_f64() * 1000.0;

    // ── Step 6: Persist + report ────────────────────────────────────────
    let outer_proof_bytes = postcard::to_allocvec(&outer_proof).expect("serialize outer proof");
    write_artifact("bip39_to_solana_layer1", &outer_proof_bytes);

    eprintln!("\n=== Layer-1 recursion spike ===");
    eprintln!("inner proof bytes:    {:>10} ({:.2} MB)", inner_bytes.len(), inner_bytes.len() as f64 / 1024.0 / 1024.0);
    eprintln!("layer-1 proof bytes:  {:>10} ({:.2} MB)", outer_proof_bytes.len(), outer_proof_bytes.len() as f64 / 1024.0 / 1024.0);
    eprintln!("layer-1 prove wall:   {:>10.2} ms", outer_prove_ms);
    eprintln!("layer-1 verify wall:  {:>10.2} ms", outer_verify_ms);
    eprintln!("total wall:           {:>10.2} s", total.elapsed().as_secs_f64());
}

/// Parse `WitnessId(<n>)` out of a runner error's debug string.
fn extract_missing_widx(err_debug: &str) -> Option<u32> {
    let start = err_debug.find("WitnessId(")? + "WitnessId(".len();
    let rest = &err_debug[start..];
    let end = rest.find(')')?;
    rest[..end].trim().parse().ok()
}

/// Walk circuit metadata + ops to attribute an unset witness slot.
fn diagnose_unset_witness(circuit: &Circuit<Challenge>, target: WitnessId) {
    let in_public = circuit
        .public_rows
        .iter()
        .position(|w| *w == target);
    let in_private = circuit
        .private_input_rows
        .iter()
        .position(|w| *w == target);
    eprintln!(
        "[diag] target={} | public_rows idx={:?} | private_rows idx={:?} | total private_flat_len={}",
        target.0,
        in_public,
        in_private,
        circuit.private_flat_len,
    );

    let mut producer_kind = "none";
    let mut consumer_kinds: Vec<String> = Vec::new();
    let mut consumer_details: Vec<String> = Vec::new();
    let mut npo_inputs: Vec<(u32, usize, usize)> = Vec::new(); // (op_id, group, idx)
    let mut npo_outputs: Vec<(u32, usize, usize)> = Vec::new();

    for (op_idx, op) in circuit.ops.iter().enumerate() {
        match op {
            Op::Const { out, .. } => {
                if *out == target {
                    producer_kind = "Const";
                }
            }
            Op::Public { out, .. } => {
                if *out == target {
                    producer_kind = "Public";
                }
            }
            Op::Alu { a, b, c, out, intermediate_out, kind } => {
                if *out == target {
                    producer_kind = match kind {
                        AluOpKind::Add => "Alu::Add(out)",
                        AluOpKind::Mul => "Alu::Mul(out)",
                        AluOpKind::BoolCheck => "Alu::BoolCheck(out)",
                        AluOpKind::MulAdd => "Alu::MulAdd(out)",
                        AluOpKind::HornerAcc => "Alu::HornerAcc(out)",
                    };
                }
                if *a == target || *b == target || c.map_or(false, |w| w == target) {
                    consumer_kinds.push(format!("Alu::{kind:?}(operand)"));
                    consumer_details.push(format!(
                        "  op_idx={op_idx} kind={kind:?} a={} b={} c={:?} out={} inter={:?}",
                        a.0, b.0, c.map(|w| w.0), out.0, intermediate_out.map(|w| w.0)
                    ));
                }
                if intermediate_out.map_or(false, |w| w == target) {
                    producer_kind = "Alu::intermediate_out";
                }
            }
            Op::Hint { inputs, outputs, .. } => {
                if outputs.contains(&target) {
                    producer_kind = "Hint(output)";
                }
                if inputs.contains(&target) {
                    consumer_kinds.push("Hint(input)".to_string());
                }
            }
            Op::NonPrimitiveOpWithExecutor { inputs, outputs, op_id, .. } => {
                for (gi, grp) in inputs.iter().enumerate() {
                    for (xi, w) in grp.iter().enumerate() {
                        if *w == target {
                            npo_inputs.push((op_id.0, gi, xi));
                        }
                    }
                }
                for (gi, grp) in outputs.iter().enumerate() {
                    for (xi, w) in grp.iter().enumerate() {
                        if *w == target {
                            npo_outputs.push((op_id.0, gi, xi));
                        }
                    }
                }
            }
        }
    }
    eprintln!(
        "[diag] producer_kind={} | alu/hint consumers={} | npo_inputs={:?} | npo_outputs={:?}",
        producer_kind,
        consumer_kinds.len(),
        npo_inputs,
        npo_outputs,
    );
    for line in &consumer_details {
        eprintln!("[diag] consumer{line}");
    }

    let expr_match: Vec<u32> = circuit
        .expr_to_widx
        .iter()
        .filter_map(|(expr_id, &widx)| (widx == target).then_some(expr_id.0))
        .collect();
    eprintln!("[diag] expr_ids mapped to target: {expr_match:?}");

    // Also dump a window of ops around the consumer indices, to give context.
    if let Some(first) = consumer_details.first() {
        if let Some(idx_str) = first
            .split_whitespace()
            .find(|s| s.starts_with("op_idx="))
            .map(|s| s.trim_start_matches("op_idx=").to_string())
        {
            if let Ok(idx) = idx_str.parse::<usize>() {
                let start = idx.saturating_sub(3);
                let end = (idx + 4).min(circuit.ops.len());
                eprintln!("[diag] ops window around consumer (idx {start}..{end}):");
                for i in start..end {
                    eprintln!("[diag]   [{i}] {:?}", &circuit.ops[i]);
                }
            }
        }
    }
    if let Some(rewrite) = &circuit.witness_rewrite {
        if let Some(canon) = rewrite.get(&target) {
            eprintln!("[diag] witness_rewrite: {} -> {}", target.0, canon.0);
        } else {
            // Reverse lookup: does any other widx rewrite TO target?
            let to_target: Vec<u32> = rewrite
                .iter()
                .filter_map(|(dup, canon)| (*canon == target).then_some(dup.0))
                .collect();
            eprintln!("[diag] witness_rewrite reverse (others -> target): {to_target:?}");
        }
    }
}
