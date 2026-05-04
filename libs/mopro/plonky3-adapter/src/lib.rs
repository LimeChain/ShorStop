//! Plonky3 adapter — naive PoC.
//!
//! Fibonacci AIR proven over BabyBear with Poseidon2-FRI. Pattern copied
//! from the canonical `p3-uni-stark/tests/fib_air.rs` for v0.5.2 — the API
//! shifts with each release, so when we bump versions we re-sync against
//! that test file.

use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{default_babybear_poseidon2_16, BabyBear, Poseidon2BabyBear};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32, PrimeField64};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{prove, verify, StarkConfig};
use serde::{Deserialize, Serialize};

const NUM_FIBONACCI_COLS: usize = 2;

type Val = BabyBear;
type Perm = Poseidon2BabyBear<16>;
type ValHash = PaddingFreeSponge<Perm, 16, 8, 8>;
type ValCompress = TruncatedPermutation<Perm, 2, 8, 16>;
type ValMmcs =
    MerkleTreeMmcs<<Val as Field>::Packing, <Val as Field>::Packing, ValHash, ValCompress, 2, 8>;
type Challenge = BinomialExtensionField<Val, 4>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = DuplexChallenger<Val, Perm, 16, 8>;
type Dft = Radix2DitParallel<Val>;
type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
type Cfg = StarkConfig<Pcs, Challenge, Challenger>;

/// Width-2 Fibonacci AIR. Public values: `[a_0, a_1, claimed_final]`.
/// Constraints:
///   - first row:  left == a_0, right == a_1
///   - transition: next.left == cur.right, next.right == cur.left + cur.right
///   - last row:   right == claimed_final
pub struct FibonacciAir;

impl<F> BaseAir<F> for FibonacciAir {
    fn width(&self) -> usize {
        NUM_FIBONACCI_COLS
    }
    fn num_public_values(&self) -> usize {
        3
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(2)
    }
}

struct FibonacciRow<F> {
    left: F,
    right: F,
}

impl<F> Borrow<FibonacciRow<F>> for [F] {
    fn borrow(&self) -> &FibonacciRow<F> {
        debug_assert_eq!(self.len(), NUM_FIBONACCI_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to::<FibonacciRow<F>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(shorts.len(), 1);
        &shorts[0]
    }
}

impl<AB: AirBuilder> Air<AB> for FibonacciAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let pis = builder.public_values();
        let a = pis[0];
        let b = pis[1];
        let x = pis[2];

        let local: &FibonacciRow<AB::Var> = main.current_slice().borrow();
        let next: &FibonacciRow<AB::Var> = main.next_slice().borrow();

        let mut when_first_row = builder.when_first_row();
        when_first_row.assert_eq(local.left, a);
        when_first_row.assert_eq(local.right, b);

        let mut when_transition = builder.when_transition();
        when_transition.assert_eq(local.right, next.left);
        when_transition.assert_eq(local.left + local.right, next.right);

        builder.when_last_row().assert_eq(local.right, x);
    }
}

fn generate_trace<F: PrimeField64>(a: u64, b: u64, n: usize) -> RowMajorMatrix<F> {
    assert!(n.is_power_of_two());
    let mut trace = RowMajorMatrix::new(F::zero_vec(n * NUM_FIBONACCI_COLS), NUM_FIBONACCI_COLS);
    let (prefix, rows, suffix) = unsafe { trace.values.align_to_mut::<FibonacciRow<F>>() };
    assert!(prefix.is_empty());
    assert!(suffix.is_empty());
    assert_eq!(rows.len(), n);
    rows[0].left = F::from_u64(a);
    rows[0].right = F::from_u64(b);
    for i in 1..n {
        rows[i].left = rows[i - 1].right;
        rows[i].right = rows[i - 1].left + rows[i - 1].right;
    }
    trace
}

fn make_config() -> Cfg {
    // `default_babybear_poseidon2_16` ships with hardcoded, audited round
    // constants — no RNG needed. This is what `p3-baby-bear` recommends
    // for production-style use; the RNG-seeded form in tests is just a
    // convenience for Plonky3 internal benchmarks.
    let perm = default_babybear_poseidon2_16();
    let hash = ValHash::new(perm.clone());
    let compress = ValCompress::new(perm.clone());
    let val_mmcs = ValMmcs::new(hash, compress, 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let fri_params = FriParameters {
        log_blowup: 1,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: 64,
        commit_proof_of_work_bits: 16,
        query_proof_of_work_bits: 16,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(dft, val_mmcs, fri_params);
    let challenger = Challenger::new(perm);
    Cfg::new(pcs, challenger)
}

#[derive(Serialize, Deserialize)]
struct EncodedProof {
    proof_bytes: Vec<u8>,
    /// `[a_0, a_1, claimed_final]` — kept alongside the proof so the verifier
    /// can reconstruct the public-value vector without the caller passing all
    /// three.
    public_values: Vec<u32>,
}

#[derive(Debug, thiserror::Error)]
pub enum Plonky3Error {
    #[error("num_steps must be a power of two and >= 4")]
    BadStepCount,
    #[error("encode error: {0}")]
    Encode(String),
    #[error("decode error: {0}")]
    Decode(String),
}

/// Prove the Fibonacci sequence starting `(a_0=0, a_1=1)`, run for `num_steps`
/// rows. Public values committed: `[0, 1, fib_{num_steps - 1}]`.
pub fn prove_fibonacci(num_steps: u32) -> Result<Vec<u8>, Plonky3Error> {
    let n = num_steps as usize;
    if n < 4 || !n.is_power_of_two() {
        return Err(Plonky3Error::BadStepCount);
    }

    let trace = generate_trace::<Val>(0, 1, n);
    // Last row, right column. By trace construction this equals the
    // (n-1)-th Fibonacci-style number for our recurrence.
    let final_right = trace.values[(n - 1) * NUM_FIBONACCI_COLS + 1];

    let pis = vec![Val::ZERO, Val::ONE, final_right];

    let config = make_config();
    let proof = prove(&config, &FibonacciAir, trace, &pis);

    let proof_bytes =
        postcard::to_allocvec(&proof).map_err(|e| Plonky3Error::Encode(e.to_string()))?;
    let encoded = EncodedProof {
        proof_bytes,
        public_values: pis.iter().map(|f| f.as_canonical_u32()).collect(),
    };
    postcard::to_allocvec(&encoded).map_err(|e| Plonky3Error::Encode(e.to_string()))
}

/// Verify a proof produced by `prove_fibonacci`. Returns `Ok(false)` if the
/// proof is well-formed but rejected, or if the embedded public values don't
/// match `claimed_final`.
pub fn verify_fibonacci(proof_bytes: &[u8], claimed_final: u32) -> Result<bool, Plonky3Error> {
    let encoded: EncodedProof =
        postcard::from_bytes(proof_bytes).map_err(|e| Plonky3Error::Decode(e.to_string()))?;

    if encoded.public_values.len() != 3
        || encoded.public_values[0] != 0
        || encoded.public_values[1] != 1
        || encoded.public_values[2] != claimed_final
    {
        return Ok(false);
    }

    let pis: Vec<Val> = encoded
        .public_values
        .iter()
        .map(|&u| Val::from_u32(u))
        .collect();

    let proof: p3_uni_stark::Proof<Cfg> = postcard::from_bytes(&encoded.proof_bytes)
        .map_err(|e| Plonky3Error::Decode(e.to_string()))?;

    let config = make_config();
    Ok(verify(&config, &FibonacciAir, &proof, &pis).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fibonacci_roundtrip_small() {
        let proof = prove_fibonacci(8).unwrap();
        assert!(verify_fibonacci(&proof, 21).unwrap());
        assert!(!verify_fibonacci(&proof, 99).unwrap());
    }

    #[test]
    fn rejects_non_power_of_two() {
        assert!(matches!(
            prove_fibonacci(7),
            Err(Plonky3Error::BadStepCount)
        ));
    }
}
