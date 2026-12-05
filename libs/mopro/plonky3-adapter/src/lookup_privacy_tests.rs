//! Regression checks for upstream PR #2591; these tests do not establish zero knowledge.
//!
//! The byte-bus fixture and public transcript replay are adapted from
//! Plonky3 `batch-stark/tests/zk_lookup_terminals.rs`, revision
//! 62b250308b405e4a03181f0884d55b504d1657f3, under its MIT license:
//!
//! Copyright (c) 2022 The Plonky3 Authors
//!
//! Permission is hereby granted, free of charge, to any person obtaining a copy
//! of this software and associated documentation files (the "Software"), to deal
//! in the Software without restriction, including without limitation the rights
//! to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//! copies of the Software, and to permit persons to whom the Software is
//! furnished to do so, subject to the following conditions:
//!
//! The above copyright notice and this permission notice shall be included in
//! all copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//! IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//! FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//! AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//! LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//! OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
//! THE SOFTWARE.

use crate::{make_config, Cfg, Challenge, Challenger, Pcs as NativePcs, Val};
use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_batch_stark::config::Commitment;
use p3_batch_stark::{
    prove_batch, verify_batch, BatchProof, BatchShape, BatchVerifierTranscript, CommonData,
    ProverData, StarkGenericConfig, StarkInstance,
};
use p3_commit::{
    CommitmentOpening, OpenedValues, OpeningRequest, Pcs, PeriodicLdeTable, UnivariateStarkPcs,
};
use p3_field::PrimeCharacteristicRing;
use p3_lookup::{Count, InteractionBuilder, LogUpGadget, Lookup, LookupProtocol, LookupTerminal};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::StarkConfig;

const LOG_HEIGHT: usize = 8;
const HEIGHT: usize = 1 << LOG_HEIGHT;

type NativeDomain = <NativePcs as Pcs<Challenge, Challenger>>::Domain;
type NativeCommitment = <NativePcs as Pcs<Challenge, Challenger>>::Commitment;
type NativeProverData = <NativePcs as Pcs<Challenge, Challenger>>::ProverData;
type NativeProof = <NativePcs as Pcs<Challenge, Challenger>>::Proof;
type NativeError = <NativePcs as Pcs<Challenge, Challenger>>::Error;
type NativeProverError = <NativePcs as Pcs<Challenge, Challenger>>::ProverError;
type ZeroOffsetConfig = StarkConfig<ZeroOffsetPcs, Challenge, Challenger>;

/// Test-only ablation: preserve the entire hiding PCS, but disable terminal offsets.
/// Upstream batch-STARK uses `sample_hiding_values` only for these offsets.
#[derive(Clone)]
struct ZeroOffsetPcs(NativePcs);

impl Pcs<Challenge, Challenger> for ZeroOffsetPcs {
    type Domain = NativeDomain;
    type Commitment = NativeCommitment;
    type ProverData = NativeProverData;
    type Proof = NativeProof;
    type Error = NativeError;
    type ProverError = NativeProverError;

    fn natural_domain_for_degree(&self, degree: usize) -> Self::Domain {
        <NativePcs as Pcs<Challenge, Challenger>>::natural_domain_for_degree(&self.0, degree)
    }

    fn commit(
        &self,
        evaluations: impl IntoIterator<Item = (Self::Domain, RowMajorMatrix<Val>)>,
    ) -> Result<(Self::Commitment, Self::ProverData), Self::ProverError> {
        <NativePcs as Pcs<Challenge, Challenger>>::commit(&self.0, evaluations)
    }

    fn open(
        &self,
        requests: Vec<OpeningRequest<'_, Self::ProverData, Challenge>>,
        challenger: &mut Challenger,
    ) -> Result<(OpenedValues<Challenge>, Self::Proof), Self::ProverError> {
        <NativePcs as Pcs<Challenge, Challenger>>::open(&self.0, requests, challenger)
    }

    fn verify(
        &self,
        rounds: Vec<CommitmentOpening<Challenge, Self::Commitment, Self::Domain>>,
        proof: &Self::Proof,
        challenger: &mut Challenger,
    ) -> Result<(), Self::Error> {
        <NativePcs as Pcs<Challenge, Challenger>>::verify(&self.0, rounds, proof, challenger)
    }
}

impl UnivariateStarkPcs<Challenge, Challenger> for ZeroOffsetPcs {
    type EvaluationsOnDomain<'a> =
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::EvaluationsOnDomain<'a>;
    const ZK: bool = <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::ZK;

    fn log_max_trace_height(&self) -> usize {
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::log_max_trace_height(&self.0)
    }
    fn log_min_trace_height(&self) -> usize {
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::log_min_trace_height(&self.0)
    }
    fn commit_preprocessing(
        &self,
        evaluations: impl IntoIterator<Item = (Self::Domain, RowMajorMatrix<Val>)>,
    ) -> Result<(Self::Commitment, Self::ProverData), Self::ProverError> {
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::commit_preprocessing(
            &self.0,
            evaluations,
        )
    }
    fn commit_quotient(
        &self,
        domain: Self::Domain,
        evaluations: RowMajorMatrix<Val>,
        num_chunks: usize,
    ) -> Result<(Self::Commitment, Self::ProverData), Self::ProverError> {
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::commit_quotient(
            &self.0,
            domain,
            evaluations,
            num_chunks,
        )
    }
    fn get_quotient_ldes(
        &self,
        evaluations: impl IntoIterator<Item = (Self::Domain, RowMajorMatrix<Val>)>,
        num_chunks: usize,
    ) -> Result<Vec<RowMajorMatrix<Val>>, Self::ProverError> {
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::get_quotient_ldes(
            &self.0,
            evaluations,
            num_chunks,
        )
    }
    fn commit_ldes(
        &self,
        ldes: Vec<RowMajorMatrix<Val>>,
    ) -> Result<(Self::Commitment, Self::ProverData), Self::ProverError> {
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::commit_ldes(&self.0, ldes)
    }
    fn get_evaluations_on_domain<'a>(
        &self,
        data: &'a Self::ProverData,
        idx: usize,
        domain: Self::Domain,
    ) -> Self::EvaluationsOnDomain<'a> {
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::get_evaluations_on_domain(
            &self.0, data, idx, domain,
        )
    }
    fn get_evaluations_on_domain_no_random<'a>(
        &self,
        data: &'a Self::ProverData,
        idx: usize,
        domain: Self::Domain,
    ) -> Self::EvaluationsOnDomain<'a> {
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::get_evaluations_on_domain_no_random(&self.0, data, idx, domain)
    }
    fn open_with_preprocessing(
        &self,
        requests: Vec<OpeningRequest<'_, Self::ProverData, Challenge>>,
        challenger: &mut Challenger,
        preprocessing: Option<usize>,
    ) -> Result<(OpenedValues<Challenge>, Self::Proof), Self::ProverError> {
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::open_with_preprocessing(
            &self.0,
            requests,
            challenger,
            preprocessing,
        )
    }
    fn verify_with_preprocessing(
        &self,
        rounds: Vec<CommitmentOpening<Challenge, Self::Commitment, Self::Domain>>,
        proof: &Self::Proof,
        challenger: &mut Challenger,
        preprocessing: Option<usize>,
    ) -> Result<(), Self::Error> {
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::verify_with_preprocessing(
            &self.0,
            rounds,
            proof,
            challenger,
            preprocessing,
        )
    }
    fn get_opt_randomization_poly_commitment(
        &self,
        domains: impl IntoIterator<Item = Self::Domain>,
    ) -> Result<Option<(Self::Commitment, Self::ProverData)>, Self::ProverError> {
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::get_opt_randomization_poly_commitment(&self.0, domains)
    }
    fn sample_hiding_values(&self, count: usize) -> Vec<Challenge> {
        Challenge::zero_vec(count)
    }
    fn build_periodic_lde_table(
        &self,
        columns: &[Vec<Val>],
        trace_domain: Self::Domain,
        quotient_domain: Self::Domain,
    ) -> PeriodicLdeTable<Val> {
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::build_periodic_lde_table(
            &self.0,
            columns,
            trace_domain,
            quotient_domain,
        )
    }
}

#[derive(Clone, Copy, Debug)]
enum ByteBusAir {
    NoLookup,
    Balanced,
    Sender,
    Table,
}

impl<F> BaseAir<F> for ByteBusAir {
    fn width(&self) -> usize {
        2
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl<AB> Air<AB> for ByteBusAir
where
    AB: AirBuilder + PermutationAirBuilder + InteractionBuilder,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let (value, count) = (local[0], local[1]);
        builder.assert_bool(count);
        match self {
            Self::NoLookup => builder.assert_zero(count),
            Self::Sender | Self::Balanced => {
                builder.push_interaction("byte", [value.into()], Count::bounded(count.into(), 1));
                if matches!(self, Self::Balanced) {
                    let count: AB::Expr = count.into();
                    builder.push_interaction("byte", [value.into()], Count::provided(-count));
                }
            }
            Self::Table => {
                let count: AB::Expr = count.into();
                builder.push_interaction("byte", [value.into()], Count::provided(-count));
            }
        }
    }
}

fn sender_trace(secret: u8) -> RowMajorMatrix<Val> {
    let mut values = Val::zero_vec(HEIGHT * 2);
    values[0] = Val::from_u8(secret);
    values[1] = Val::ONE;
    RowMajorMatrix::new(values, 2)
}

fn table_trace(secret: u8) -> RowMajorMatrix<Val> {
    let mut values = Val::zero_vec(HEIGHT * 2);
    for row in 0..HEIGHT {
        values[2 * row] = Val::from_usize(row);
    }
    values[2 * usize::from(secret) + 1] = Val::ONE;
    RowMajorMatrix::new(values, 2)
}

// The bounds keep the generic helper restricted to the exact production field,
// challenger, domain, and commitment; only the offset ablation varies.
fn prove_fixture<SC>(
    config: &SC,
    airs: &[ByteBusAir],
    traces: &[RowMajorMatrix<Val>],
) -> (BatchProof<SC>, ProverData<SC>)
where
    SC: StarkGenericConfig<Challenge = Challenge, Challenger = Challenger>,
    SC::Pcs: UnivariateStarkPcs<
            Challenge,
            Challenger,
            Domain = NativeDomain,
            Commitment = NativeCommitment,
            ProverData = NativeProverData,
            ProverError = NativeProverError,
        > + Sync,
{
    let data = ProverData::<SC>::from_airs_and_degrees(
        config,
        airs,
        &vec![LOG_HEIGHT + config.is_zk(); airs.len()],
    )
    .unwrap();
    let traces: Vec<_> = traces.iter().collect();
    let public_values = vec![vec![]; airs.len()];
    let instances = StarkInstance::new_multiple(airs, &traces, &public_values);
    let proof = prove_batch(config, &instances, &data).unwrap();
    verify_batch(config, airs, &proof, &public_values, &data.common).unwrap();
    (proof, data)
}

/// This attack consumes only the public proof, configuration, and common AIR data.
fn matching_candidates<SC>(config: &SC, proof: &BatchProof<SC>, common: &CommonData<SC>) -> Vec<u8>
where
    SC: StarkGenericConfig<Challenge = Challenge, Challenger = Challenger>,
    SC::Pcs: UnivariateStarkPcs<
            Challenge,
            Challenger,
            Domain = NativeDomain,
            Commitment = NativeCommitment,
            ProverData = NativeProverData,
            ProverError = NativeProverError,
        > + Sync,
{
    let all_lookups: Vec<&[Lookup<Val>]> = common.lookups.iter().map(|l| &**l).collect();
    let shape = BatchShape {
        trace_widths: vec![2, 2],
        public_value_counts: vec![0, 0],
        preprocessed_widths: vec![0, 0],
        has_preprocessed_commitment: false,
        num_lookup_instances: 2,
        lookup_pow_bits: config.lookup_proof_of_work_bits(),
        has_randomization_commitment: true,
        ood_pow_bits: config.ood_proof_of_work_bits(),
    };
    let mut challenger = config.initialise_challenger();
    let mut transcript = BatchVerifierTranscript::<Challenger, Val, Challenge, Commitment<SC>>::new(
        &mut challenger,
        shape,
    );
    transcript.instance_bindings(&proof.degree_bits);
    transcript.main_phase(proof.commitments.main.clone(), &[vec![], vec![]]);
    transcript.preprocessed_phase(None);
    let gadget = LogUpGadget::new();
    let challenges = transcript
        .lookup_phase(&all_lookups, &gadget, proof.lookup_pow_witness)
        .unwrap();
    transcript.abort();
    let published = proof.lookup_terminals[0].unwrap().0;
    (0..=u8::MAX)
        .filter(|&candidate| {
            let (_, terminal) = gadget.generate_permutation::<Val, Challenge>(
                &sender_trace(candidate),
                &None,
                &[],
                &[],
                all_lookups[0],
                &challenges[0],
            );
            terminal.unwrap().0 == published
        })
        .collect()
}

#[test]
#[ignore = "native proof regression; run individually with the production security parameters"]
fn hiding_terminals_resist_byte_dictionary_attack() {
    let config = make_config();
    for secret in [0x00, 0x5a, 0xff] {
        let (proof, data) = prove_fixture(
            &config,
            &[ByteBusAir::Sender, ByteBusAir::Table],
            &[sender_trace(secret), table_trace(secret)],
        );
        let matches = matching_candidates(&config, &proof, &data.common);
        // Uniform masks can collide with this finite dictionary with negligible probability.
        assert!(
            matches.is_empty(),
            "secret {secret:#04x}: exposed terminal matches {matches:?}"
        );
    }
}

#[test]
#[ignore = "native proof negative control; run individually with the production security parameters"]
fn zero_offsets_recover_exact_byte_despite_hiding_pcs() {
    let native = make_config();
    let config = ZeroOffsetConfig::new(
        ZeroOffsetPcs(native.pcs().clone()),
        native.initialise_challenger(),
    )
    .with_lookup_proof_of_work_bits(native.lookup_proof_of_work_bits())
    .with_ood_proof_of_work_bits(native.ood_proof_of_work_bits());
    assert_eq!(config.is_zk(), 1);
    for secret in [0x00, 0x5a, 0xff] {
        let (proof, data) = prove_fixture(
            &config,
            &[ByteBusAir::Sender, ByteBusAir::Table],
            &[sender_trace(secret), table_trace(secret)],
        );
        assert!(proof.commitments.random.is_some());
        assert_eq!(
            matching_candidates(&config, &proof, &data.common),
            vec![secret]
        );
    }
}

#[test]
#[ignore = "native proof regression; run individually with the production security parameters"]
fn lookup_terminal_presence_and_single_air_balance_are_checked() {
    let config = make_config();
    let public_values = vec![vec![]];
    let (mut absent, absent_data) = prove_fixture(
        &config,
        &[ByteBusAir::NoLookup],
        &[RowMajorMatrix::new(Val::zero_vec(HEIGHT * 2), 2)],
    );
    assert!(absent.lookup_terminals[0].is_none());
    absent.lookup_terminals[0] = Some(LookupTerminal(Challenge::ZERO));
    assert!(verify_batch(
        &config,
        &[ByteBusAir::NoLookup],
        &absent,
        &public_values,
        &absent_data.common
    )
    .is_err());
    let (mut balanced, balanced_data) =
        prove_fixture(&config, &[ByteBusAir::Balanced], &[sender_trace(0x5a)]);
    assert_eq!(balanced.lookup_terminals[0].unwrap().0, Challenge::ZERO);
    balanced.lookup_terminals[0] = None;
    assert!(verify_batch(
        &config,
        &[ByteBusAir::Balanced],
        &balanced,
        &public_values,
        &balanced_data.common
    )
    .is_err());
}

#[test]
#[ignore = "native proof adversarial regression; run individually with the production security parameters"]
fn terminal_redistribution_and_permutation_opening_tampering_are_rejected() {
    let config = make_config();
    let airs = [ByteBusAir::Sender, ByteBusAir::Table];
    let public_values = vec![vec![], vec![]];
    let (mut proof, data) = prove_fixture(&config, &airs, &[sender_trace(0x5a), table_trace(0x5a)]);
    let original_first = proof.lookup_terminals[0];
    proof.lookup_terminals[0] = None;
    assert!(verify_batch(&config, &airs, &proof, &public_values, &data.common).is_err());
    proof.lookup_terminals[0] = original_first;
    let delta = Challenge::ONE;
    proof.lookup_terminals[0].as_mut().unwrap().0 += delta;
    proof.lookup_terminals[1].as_mut().unwrap().0 -= delta;
    assert_eq!(
        proof
            .lookup_terminals
            .iter()
            .flatten()
            .map(|t| t.0)
            .sum::<Challenge>(),
        Challenge::ZERO
    );
    assert!(verify_batch(&config, &airs, &proof, &public_values, &data.common).is_err());
    proof.lookup_terminals[0].as_mut().unwrap().0 -= delta;
    proof.lookup_terminals[1].as_mut().unwrap().0 += delta;
    proof.opened_values.instances[0].permutation_local[0] += delta;
    assert!(verify_batch(&config, &airs, &proof, &public_values, &data.common).is_err());
}

#[test]
fn terminal_mask_algebra_includes_zero_gamma_exception() {
    let config: Cfg = make_config();
    let mut offsets =
        <NativePcs as UnivariateStarkPcs<Challenge, Challenger>>::sample_hiding_values(
            config.pcs(),
            2,
        );
    offsets.push(-offsets.iter().copied().sum::<Challenge>());
    assert_eq!(offsets.iter().copied().sum::<Challenge>(), Challenge::ZERO);
    let gadget = LogUpGadget::new();
    let raw = LookupTerminal(Challenge::from_u8(17));
    // Upstream samples gamma from the full extension field, including zero.
    // At gamma = 0 the published terminal equals the raw terminal even with a nonzero offset.
    let offset = Challenge::from_u8(9);
    assert_eq!(
        gadget.masked_terminal(raw, offset, Challenge::ZERO).0,
        raw.0
    );
    let gamma = Challenge::from_u8(3);
    assert_eq!(
        gadget.masked_terminal(raw, offset, gamma).0,
        raw.0 + gamma * offset
    );
    assert_ne!(gadget.masked_terminal(raw, offset, gamma).0, raw.0);
    let raw_sums = [
        Challenge::from_u8(7),
        Challenge::from_u8(11),
        -Challenge::from_u8(18),
    ];
    let masked: Vec<_> = raw_sums
        .iter()
        .zip(&offsets)
        .map(|(&sum, &offset)| Some(gadget.masked_terminal(LookupTerminal(sum), offset, gamma)))
        .collect();
    gadget.verify_terminal_sum(&masked).unwrap();
}
