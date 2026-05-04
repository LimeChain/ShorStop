//! Plonky3 adapter — naive PoC.
//!
//! Fibonacci AIR proven over BabyBear with Poseidon2-FRI. Pattern copied
//! from the canonical `p3-uni-stark/tests/fib_air.rs` for v0.5.2 — the API
//! shifts with each release, so when we bump versions we re-sync against
//! that test file.

use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::BabyBear;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{PrimeCharacteristicRing, PrimeField32, PrimeField64};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_keccak_air::{KeccakAir, generate_trace_rows};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{StarkConfig, prove, verify};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};

/// Cryptographically-secure infallible RNG: SysRng (OS entropy) wrapped to
/// panic on the OS read failure that virtually never happens. We use an
/// alias so the long type doesn't appear in every signature.
type SecureRng = UnwrapErr<SysRng>;

const NUM_FIBONACCI_COLS: usize = 2;

// ── Hiding (ZK) STARK config ─────────────────────────────────────────────
//
// The base Plonky3 prover (using `MerkleTreeMmcs` + `TwoAdicFriPcs`) is a
// sound argument of knowledge but is NOT zero-knowledge — its FRI
// commitments leak evaluations of the witness polynomial that, with
// enough queries, can reconstruct bits of the secret. For a recovery
// system whose witness is the secret, that's fatal.
//
// The hiding variants (`MerkleTreeHidingMmcs` + `HidingFriPcs`) add salt
// to Merkle leaves and mask the trace polynomial. Same protocol surface
// but ZK — see `poseidon2-air/examples/prove_poseidon2_baby_bear_keccak_zk.rs`.
//
// We mirror that example's setup (Keccak-based Merkle hashing, since
// SHA-NI/crypto extensions make Keccak faster on host than Poseidon2).
//
// We use `UnwrapErr<SysRng>` (rand 0.10's OS-entropy RNG, always
// cryptographically secure) for the masking randomness. The upstream
// `_zk` example uses `SmallRng` (xoshiro), which is fast and deterministic
// but NOT CSPRNG-grade — its hiding masks would be predictable and ZK
// moot. `SysRng` is stateless and reads from `getentropy(2)` on Apple
// and `getrandom(2)` on Linux/Android; its native trait is `TryRng`
// (since OS reads can theoretically fail). `UnwrapErr` adapts that to
// the infallible `Rng` trait by panicking on the basically-impossible
// failure path — Plonky3's hiding MMCS requires `Rng + Clone`.
type Val = BabyBear;
type Challenge = BinomialExtensionField<Val, 4>;
type ByteHash = Keccak256Hash;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type MyCompress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
type ValMmcs = MerkleTreeHidingMmcs<
    [Val; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    FieldHash,
    MyCompress,
    SecureRng,
    2,
    4,
    4,
>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
type Dft = Radix2DitParallel<Val>;
type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, SecureRng>;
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
    let byte_hash = ByteHash {};
    let u64_hash = U64Hash::new(KeccakF {});
    let field_hash = FieldHash::new(u64_hash);
    let compress = MyCompress::new(u64_hash);

    // The MMCS RNG salts each Merkle leaf; the PCS RNG masks the trace.
    // Independent seeds so the two streams don't share state.
    let val_mmcs = ValMmcs::new(field_hash, compress, 0, UnwrapErr(SysRng));
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    // Upstream's `FriParameters::new_benchmark_zk` was added after 0.5.2;
    // inline the same values to keep semantics identical to the upstream
    // ZK example (`prove_poseidon2_baby_bear_keccak_zk.rs`).
    let fri_params = FriParameters {
        log_blowup: 2,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: 100,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 16,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(dft, val_mmcs, fri_params, 4, UnwrapErr(SysRng));
    let challenger = Challenger::from_hasher(vec![], byte_hash);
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

/// Prove `num_perms` independent Keccak-f permutations using
/// `p3-keccak-air` over BabyBear. Mirrors the upstream
/// `prove_goldilocks_keccak.rs` example but with our existing BabyBear /
/// Poseidon2-FRI config — same field as our Fibonacci adapter so the
/// memory/time numbers can be compared apples-to-apples.
///
/// Returns the encoded proof. No public values (the keccak-air is
/// self-contained: it asserts state transitions, not specific I/O).
pub fn prove_keccak_perms(num_perms: u32) -> Result<Vec<u8>, Plonky3Error> {
    let n = num_perms as usize;
    if n == 0 {
        return Err(Plonky3Error::BadStepCount);
    }
    // SysRng for the trace inputs too (consistent with the masking RNG).
    use rand::RngExt;
    let mut rng = UnwrapErr(SysRng);
    let inputs: Vec<[u64; 25]> = (0..n)
        .map(|_| std::array::from_fn(|_| rng.random::<u64>()))
        .collect();
    let trace = generate_trace_rows::<Val>(inputs, 1);

    let config = make_config();
    let proof = prove(&config, &KeccakAir {}, trace, &[]);
    postcard::to_allocvec(&proof).map_err(|e| Plonky3Error::Encode(e.to_string()))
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

    /// Sweep tests for memory benchmarking against binius. Ignored; invoke
    /// individually via `/usr/bin/time -l <bin> --include-ignored --exact <name>`.
    /// We're measuring how Plonky3 prover memory scales with trace length —
    /// a direct comparison with the binius PBKDF2 sweep in MoproSetup.md §25.
    #[test]
    #[ignore]
    fn fibonacci_zk_roundtrip_1024() {
        let _ = prove_fibonacci(1024).unwrap();
    }

    #[test]
    #[ignore]
    fn fibonacci_zk_roundtrip_16384() {
        let _ = prove_fibonacci(16384).unwrap();
    }

    #[test]
    #[ignore]
    fn fibonacci_zk_roundtrip_262144() {
        let _ = prove_fibonacci(262144).unwrap();
    }

    #[test]
    #[ignore]
    fn fibonacci_zk_roundtrip_1048576() {
        let _ = prove_fibonacci(1048576).unwrap();
    }

    /// Keccak-f permutation count sweep. Ignored; invoke individually with
    /// `/usr/bin/time -l` to compare against binius keccak per-permutation
    /// memory/time. Each Keccak-256 absorption of a 64-byte message ≈ 1 perm,
    /// so n=1 is the closest analog to `binius_adapter::prove_eth_address`'s
    /// L6 Keccak portion.
    #[test]
    #[ignore]
    fn keccak_zk_roundtrip_1() {
        let _ = prove_keccak_perms(1).unwrap();
    }

    #[test]
    #[ignore]
    fn keccak_zk_roundtrip_8() {
        let _ = prove_keccak_perms(8).unwrap();
    }

    #[test]
    #[ignore]
    fn keccak_zk_roundtrip_64() {
        let _ = prove_keccak_perms(64).unwrap();
    }

    #[test]
    #[ignore]
    fn keccak_zk_roundtrip_512() {
        let _ = prove_keccak_perms(512).unwrap();
    }

    #[test]
    #[ignore]
    fn keccak_zk_roundtrip_4096() {
        let _ = prove_keccak_perms(4096).unwrap();
    }
}
