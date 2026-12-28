// Copyright 2026 The Binius Developers

//! Zero-knowledge verification configuration for Binius64 constraint systems.
//!
//! This module provides [`ZKVerifier`], which wraps the Binius64 IOP verifier with a
//! Spartan-based zero-knowledge wrapper. The wrapper transforms the non-ZK Binius64
//! verification into a ZK proof by:
//!
//! 1. Symbolically executing the inner verifier to build an outer Spartan constraint system
//! 2. Combining inner and outer oracles into a single BaseFold ZK compiler, which commits each
//!    round's oracles as one
//! 3. At verification time, running the inner verifier through a [`ZKWrappedVerifierChannel`] that
//!    records all values as outer public inputs, then finishing with outer Spartan verification
//!
//! [`ZKWrappedVerifierChannel`]: binius_spartan_verifier::wrapper::ZKWrappedVerifierChannel

use std::{marker::PhantomData, sync::Arc};

use crate::config::B128;
use binius_core::{
	constraint_system::{ConstraintSystem, InoutSegment},
	word::Word,
};
use binius_hash::HashSuite;
use binius_iop::{
	basefold::compiler::BaseFoldVerifierCompiler,
	channel::{
		IOPVerifierChannel,
		oracle_setup::{DummyElem, OracleSetupChannel},
	},
	fri,
	merkle_tree::BinaryMerkleTreeScheme,
};
use binius_ip::channel::WordIPVerifierChannel;
use binius_spartan_frontend::{
	compiler::compile,
	constraint_system::{BlindingInfo, WitnessLayout},
};
use binius_spartan_verifier::{
	IOPVerifier as IronSpartanIOPVerifier,
	constraint_system::ConstraintSystemPadded,
	wrapper::{IronSpartanBuilderChannel, ZKWrappedVerifierChannel},
};
use binius_transcript::{VerifierTranscript, fiat_shamir::Challenger};
use binius_utils::{DeserializeBytes, SerializeBytes, serialization::SerializationError};
use bytes::{Buf, BufMut};
use digest::Output;

use crate::{protocols::shift::WiringEvalClaim, verify::IOPVerifier};

/// Zero-knowledge verifier for Binius64 constraint systems.
///
/// Wraps the Binius64 IOP verifier with a Spartan-based ZK wrapper.
/// This candidate requires explicit [`Self::setup_with_query_target`] with a constraint system,
/// then [`Self::verify`] with public inputs and a proof transcript.
#[derive(Clone)]
pub struct ZKVerifier<H: HashSuite> {
	inner_iop_verifier: IOPVerifier,
	outer_iop_verifier: IronSpartanIOPVerifier<B128>,
	outer_layout: Arc<WitnessLayout<B128>>,
	basefold_compiler: BaseFoldVerifierCompiler<B128>,
	/// The verifier creates its Merkle transcript channels with the hash suite `H`.
	_hash_marker: PhantomData<H>,
}

impl<H> ZKVerifier<H>
where
	H: HashSuite,
	Output<H::LeafHash>: DeserializeBytes,
{
	/// Implicit-target setup is disabled in this isolated benchmark candidate.
	/// Use explicit trusted [`Self::setup_with_query_target`] instead.
	/// This also makes unpatched upstream prover-cache restoration fail closed.
	pub fn setup(
		_constraint_system: ConstraintSystem,
		_log_inv_rate: usize,
	) -> Result<Self, Error> {
		Err(Error::UnsupportedCandidateParameters(
			"implicit query target setup disabled; use setup_with_query_target",
		))
	}

	/// Experimental explicit FRI query-phase target; not a composed security claim.
	/// Callers select this in trusted configuration, never from an untrusted proof.
	/// Query count flows through the combined compiler, including ZK round padding.
	pub fn setup_with_query_target(
		constraint_system: ConstraintSystem,
		log_inv_rate: usize,
		query_target_bits: usize,
	) -> Result<Self, Error> {
		if !matches!(query_target_bits, 96 | 112 | 128 | 211) {
			return Err(Error::UnsupportedCandidateParameters(
				"query target must be 96, 112, 128 or 211",
			));
		}
		if !matches!(log_inv_rate, 1 | 2 | 3 | 4) {
			return Err(Error::UnsupportedCandidateParameters(
				"log inverse rate must be 1, 2, 3 or 4",
			));
		}
		let _setup_guard = tracing::debug_span!("Setup ZK verifier").entered();

		constraint_system.validate()?;

		let log_public_words = constraint_system.log_public_words(InoutSegment::Public);

		let inner_iop_verifier = IOPVerifier::new(constraint_system, log_public_words);

		// Symbolically execute the inner verifier to build the outer constraint system.
		let dummy_inout_words =
			vec![Word::from_u64(0); inner_iop_verifier.constraint_system().n_inout];

		let outer_builder = {
			let _guard = tracing::debug_span!("Build ZK wrapper circuit").entered();
			let mut builder_channel = IronSpartanBuilderChannel::new();
			// The wiring claim is dropped rather than discharged: [`Self::verify`] checks it over
			// the public segment instead, so the circuit built here carries none of it.
			let _ = inner_iop_verifier
				.verify(&dummy_inout_words, &mut builder_channel)
				.expect("symbolic verify should not fail");
			builder_channel.finish()
		};
		let (outer_cs, outer_layout) = {
			let _guard = tracing::debug_span!("Compile ZK wrapper circuit").entered();
			compile(outer_builder)
		};

		tracing::debug!(
			n_public = outer_cs.n_public(),
			n_precommit = outer_cs.n_precommit(),
			n_private = outer_cs.n_private(),
			n_mul_constraints = outer_cs.mul_constraints().len(),
			"ZK wrapper circuit stats"
		);

		// Pad the outer constraint system for zero-knowledge.
		let n_test_queries = fri::calculate_n_test_queries(query_target_bits, log_inv_rate);
		let expected_pad = n_test_queries
			.checked_add(1)
			.ok_or(Error::UnsupportedCandidateParameters("ZK pad count overflow"))?;
		if n_test_queries < query_target_bits {
			return Err(Error::UnsupportedCandidateParameters("query count below selected target"));
		}
		let blinding_info = BlindingInfo::default();
		let outer_cs = ConstraintSystemPadded::new(outer_cs, blinding_info);
		let outer_layout = Arc::new(outer_layout.with_blinding(*outer_cs.blinding_info()));
		let outer_iop_verifier = IronSpartanIOPVerifier::new(outer_cs);

		// Transcript layout: outer precommit oracle first (committed at wrapper construction),
		// then all inner oracles, then the remaining outer oracles (private, mask). Replaying that
		// sequence against one setup channel also records where each round ends, which no
		// concatenation of the two proofs' own schedules can say.
		let oracle_schedule = {
			let mut channel = OracleSetupChannel::new(true);
			<OracleSetupChannel as IOPVerifierChannel<B128>>::recv_oracle(
				&mut channel,
				outer_iop_verifier.constraint_system().precommit_len(),
				true,
			)
			.expect("OracleSetupChannel::recv_oracle is infallible");
			// Discarded: the setup channel performs no real verification.
			let _ = inner_iop_verifier.verify(&dummy_inout_words, &mut channel);
			let public = vec![
				DummyElem::<B128>::default();
				1 << outer_iop_verifier.constraint_system().log_public()
			];
			let _ = outer_iop_verifier.verify((), &public, &mut channel);
			channel.into_oracle_schedule()
		};

		let merkle_scheme = BinaryMerkleTreeScheme::<B128, H>::new();
		let basefold_compiler = BaseFoldVerifierCompiler::new(
			&merkle_scheme,
			oracle_schedule,
			log_inv_rate,
			n_test_queries,
		);

		if basefold_compiler.fri_params().n_test_queries() != n_test_queries
			|| basefold_compiler.fri_params().rs_code().log_inv_rate() != log_inv_rate
			|| basefold_compiler
				.layouts()
				.iter()
				.any(|layout| layout.is_zk && layout.pad_len != expected_pad)
		{
			return Err(Error::UnsupportedCandidateParameters(
				"derived FRI query geometry mismatch",
			));
		}

		Ok(Self {
			inner_iop_verifier,
			outer_iop_verifier,
			outer_layout,
			basefold_compiler,
			_hash_marker: PhantomData,
		})
	}

	/// Returns a reference to the inner IOP verifier.
	pub const fn inner_iop_verifier(&self) -> &IOPVerifier {
		&self.inner_iop_verifier
	}

	/// Returns a reference to the outer spartan IOP verifier.
	pub const fn outer_iop_verifier(&self) -> &IronSpartanIOPVerifier<B128> {
		&self.outer_iop_verifier
	}

	/// Returns the witness layout of the outer Spartan constraint system.
	///
	/// The layout maps each logical wire to its position in the witness vector.
	pub fn outer_layout(&self) -> &WitnessLayout<B128> {
		&self.outer_layout
	}

	/// Returns the shared handle to the outer witness layout.
	///
	/// The prover clones this `Arc` to share the layout instead of deep-cloning it.
	pub fn outer_layout_arc(&self) -> Arc<WitnessLayout<B128>> {
		Arc::clone(&self.outer_layout)
	}

	/// Returns the BaseFold ZK verifier compiler.
	pub const fn basefold_compiler(&self) -> &BaseFoldVerifierCompiler<B128> {
		&self.basefold_compiler
	}

	/// Returns the constraint system.
	pub const fn constraint_system(&self) -> &ConstraintSystem {
		self.inner_iop_verifier.constraint_system()
	}

	/// Returns log2 of the number of public words.
	pub const fn log_public_words(&self) -> usize {
		self.inner_iop_verifier.log_public_words()
	}

	/// Returns the log of the inverse Reed–Solomon rate this verifier was set up with.
	pub fn log_inv_rate(&self) -> usize {
		self.basefold_compiler.fri_params().rs_code().log_inv_rate()
	}

	/// Verifies a ZK proof against the constraint system.
	pub fn verify<Challenger_: Challenger>(
		&self,
		inout: &[Word],
		transcript: &mut VerifierTranscript<Challenger_>,
	) -> Result<(), Error> {
		// Create BaseFold channel and wrap with outer verifier.
		let channel = self
			.basefold_compiler
			.create_channel_from_transcript::<H, Challenger_, _>(transcript);
		let mut wrapped_channel = ZKWrappedVerifierChannel::new(
			channel,
			&self.outer_iop_verifier,
			Arc::clone(&self.outer_layout),
		)?;

		// Run the inner IOP verification through the wrapped channel.
		{
			let inner_cs = self.inner_iop_verifier.constraint_system();
			let _scope = tracing::debug_span!(
				"Binius64",
				n_hidden_words = inner_cs.n_hidden_words(InoutSegment::Public),
				n_bitand = inner_cs.and_constraints.len(),
				n_intmul = inner_cs.imul_constraints.len(),
			)
			.entered();

			// The statement is observed here, and what comes back is what the IOP verifies
			// against — the same split the transparent verifier makes.
			let inout = wrapped_channel.observe_words(inout);
			let claim = self
				.inner_iop_verifier
				.verify(&inout, &mut wrapped_channel)?;

			// The wiring claim and every input it reads are public wires of the wrapper circuit, so
			// tying the claim to the constraint system is an equation between values this verifier
			// holds. Checking it here keeps the evaluation out of the circuit entirely, and the
			// wrapper's other two runs — the symbolic build and the prover's replay — emit nothing
			// for it either.
			let public_value = |elem| {
				wrapped_channel
					.public_value(elem)
					.expect("a public claim and its inputs are public wires")
			};
			WiringEvalClaim {
				inputs: claim.inputs.iter().map(public_value).collect(),
				claimed: public_value(&claim.claimed),
				eval_fn: claim.eval_fn,
			}
			.check_native()
			.map_err(crate::error::Error::from)?;
		};

		// Finish runs the outer spartan verification.
		{
			let outer_cs = self.outer_iop_verifier.constraint_system();
			let _scope = tracing::debug_span!(
				"ZK Wrapper",
				n_witness = outer_cs.n_private(),
				n_constraints = outer_cs.mul_constraints().len(),
			)
			.entered();

			wrapped_channel.finish()?;
		}

		Ok(())
	}

	/// Verifies a ZK signature of knowledge over `message`.
	///
	/// Binds `message` into the transcript before any other data, then runs the ordinary
	/// [`Self::verify`] checks. See [`crate::signature`] for details.
	pub fn verify_sig<Challenger_: Challenger>(
		&self,
		inout: &[Word],
		message: &[u8],
		transcript: &mut VerifierTranscript<Challenger_>,
	) -> Result<(), Error> {
		crate::signature::observe_message::<H, _>(&mut transcript.observe(), message);
		self.verify(inout, transcript)
	}
}

/// Verifier seed serialization is disabled in this candidate.
/// The upstream v1 seed omits the trusted query target; exporting it would lose that choice.
/// Candidate APIs always use complete explicit setup and expose no restore/cache API.
impl<H> SerializeBytes for ZKVerifier<H>
where
	H: HashSuite,
	Output<H::LeafHash>: DeserializeBytes,
{
	fn serialize(&self, _write_buf: impl BufMut) -> Result<(), SerializationError> {
		Err(SerializationError::InvalidConstruction {
			name: "candidate ZKVerifier serialization disabled: query target is not in upstream v1 format",
		})
	}
}

impl<H> DeserializeBytes for ZKVerifier<H>
where
	H: HashSuite,
	Output<H::LeafHash>: DeserializeBytes,
{
	fn deserialize(_read_buf: impl Buf) -> Result<Self, SerializationError> {
		Err(SerializationError::InvalidConstruction {
			name: "candidate ZKVerifier restoration disabled: select explicit trusted setup",
		})
	}
}

/// Error type for ZK verification.
#[derive(Debug, thiserror::Error)]
pub enum Error {
	#[error("unsupported candidate setup: {0}")]
	UnsupportedCandidateParameters(&'static str),
	#[error("inner verification error: {0}")]
	InnerVerification(#[from] crate::error::Error),
	#[error("outer verification error: {0}")]
	OuterVerification(#[from] binius_spartan_verifier::Error),
	#[error("constraint system error: {0}")]
	ConstraintSystem(#[from] binius_core::ConstraintSystemError),
}
