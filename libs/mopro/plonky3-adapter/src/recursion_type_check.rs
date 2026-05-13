//! Compile-only verification that the recursion crate's low-level API
//! accepts our existing upstream `p3_batch_stark::BatchProof<Cfg>` and
//! `ChainAir` enum.
//!
//! If this file compiles under `cargo check`, the recursion crate
//! supports our pipeline without restructuring. If it fails, the
//! compiler error is the authoritative answer.

#![allow(dead_code)]

use p3_batch_stark::{BatchProof, CommonData};
use p3_recursion::BatchStarkVerifierInputsBuilder;
use p3_recursion::pcs::{
    HidingFriProofTargets, InputProofTargets, MerkleCapTargets,
    RecExtensionValMmcs, RecValMmcs, Witness,
};

use crate::bip39_to_solana::ChainAir;
use crate::{Cfg, Challenge, FieldHash, MyCompress, Val};

type RecMmcs = RecValMmcs<Val, 8, FieldHash, MyCompress>;
type ExtMmcs = RecExtensionValMmcs<Val, Challenge, 8, RecMmcs>;
type InputProof = InputProofTargets<Val, Challenge, RecMmcs>;
type OpeningProof = HidingFriProofTargets<Val, Challenge, ExtMmcs, InputProof, Witness<Val>>;
type Comm = MerkleCapTargets<Val, 8>;

fn _allocate_accepts_upstream_batch_proof(
    circuit: &mut p3_circuit::CircuitBuilder<Challenge>,
    proof: &BatchProof<Cfg>,
    common: &CommonData<Cfg>,
    air_public_counts: &[usize],
) -> BatchStarkVerifierInputsBuilder<Cfg, Comm, OpeningProof> {
    BatchStarkVerifierInputsBuilder::<Cfg, Comm, OpeningProof>::allocate(
        circuit,
        proof,
        common,
        air_public_counts,
    )
}

fn _chain_air_satisfies_recursive_air_bound(_airs: &[ChainAir]) {
    use p3_lookup::logup::LogUpGadget;
    use p3_recursion::traits::RecursiveAir;
    fn assert_recursive_air<A: RecursiveAir<Val, Challenge, LogUpGadget>>() {}
    assert_recursive_air::<ChainAir>();
}

/// Path A check: does the uni-stark recursion verifier accept our
/// HidingFriPcs + MerkleTreeHidingMmcs config? If this compiles, path A
/// can recurse over our existing config unchanged.
fn _unistark_recursion_accepts_our_config(
    proof: &p3_uni_stark::Proof<Cfg>,
) -> p3_recursion::ProofTargets<Cfg, Comm, OpeningProof> {
    use p3_recursion::traits::Recursive;
    let mut circuit = p3_circuit::CircuitBuilder::<Challenge>::new();
    p3_recursion::ProofTargets::<Cfg, Comm, OpeningProof>::new(&mut circuit, proof)
}
