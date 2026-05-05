//! AIR constraints for the SHA-512 compression function.
//!
//! Independent implementation from `docs/sha512-spec.md` §5 (constraint
//! groups by algorithm phase) and §6 (modular-add encoding). Not a port of
//! any reference; cross-checked against PR #1563 and Binius64 in
//! `docs/sha512-reference-comparison.md`.
//!
//! Layout: each row encodes one full SHA-512 compression. All constraints
//! are intra-row — no transitions. Constraint-degree budget is ≤ 3
//! (matches Plonky3 convention); the carry cubic in `assert_add3` and the
//! XOR3 of bits in σ/Σ are the degree-3 hot spots.

use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;

use crate::sha512_air::columns::{Sha512Cols, CARRIES_PER_ADD, NUM_SHA512_COLS};
use crate::sha512_air::constants::{
    BIG_SIGMA0_ROTATIONS, BIG_SIGMA1_ROTATIONS, BITS_PER_LIMB, BLOCK_WORDS, CHAIN_LEN,
    NUM_COMPRESSION_ROUNDS, SCHEDULE_EXTENSIONS, SHA512_K, SMALL_SIGMA0_ROTATIONS,
    SMALL_SIGMA0_SHIFT, SMALL_SIGMA1_ROTATIONS, SMALL_SIGMA1_SHIFT, STATE_WORDS, U64_LIMBS,
    WORD_BITS,
};

/// Marker type implementing `Air` and `BaseAir` for the SHA-512 compression.
pub struct Sha512Air;

impl<F> BaseAir<F> for Sha512Air {
    fn width(&self) -> usize {
        NUM_SHA512_COLS
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder> Air<AB> for Sha512Air {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: &Sha512Cols<AB::Var> = (*main.current_slice()).borrow();

        eval_booleans(builder, local);
        eval_initial_state(builder, local);
        eval_message_schedule(builder, local);
        eval_compression(builder, local);
        eval_finalization(builder, local);
    }
}

/// `Σ 2^j · bits[k * BITS_PER_LIMB + j]` — packs 16 bits into one 16-bit limb.
fn pack_limb_from_bits<AB: AirBuilder>(bits: &[AB::Var; WORD_BITS], k: usize) -> AB::Expr {
    let mut acc: AB::Expr = AB::Expr::ZERO;
    for j in 0..BITS_PER_LIMB {
        let pow = AB::Expr::from_u32(1u32 << j);
        let bit_expr: AB::Expr = bits[k * BITS_PER_LIMB + j].into();
        acc = acc + pow * bit_expr;
    }
    acc
}

/// Pack a 64-bit value's 64 bit-columns into 4 × 16-bit limb expressions.
fn pack_word<AB: AirBuilder>(bits: &[AB::Var; WORD_BITS]) -> [AB::Expr; U64_LIMBS] {
    core::array::from_fn(|k| pack_limb_from_bits::<AB>(bits, k))
}

/// Convert a packed-column array (4 committed `Var`s) into 4 `Expr`s.
fn packed_to_expr<AB: AirBuilder>(p: &[AB::Var; U64_LIMBS]) -> [AB::Expr; U64_LIMBS] {
    core::array::from_fn(|k| p[k].into())
}

/// Pack 16 per-bit polynomial expressions (one per output bit position
/// in the 16-bit limb range) into one limb expression.
fn pack_limb_from_bit_exprs<AB: AirBuilder>(
    k: usize,
    bit_fn: &impl Fn(usize) -> AB::Expr,
) -> AB::Expr {
    let mut acc: AB::Expr = AB::Expr::ZERO;
    for j in 0..BITS_PER_LIMB {
        let pow = AB::Expr::from_u32(1u32 << j);
        acc = acc + pow * bit_fn(k * BITS_PER_LIMB + j);
    }
    acc
}

/// XOR of three booleans: `a + b + c − 2(ab + ac + bc) + 4abc`. Degree 3.
fn xor3_expr<AB: AirBuilder>(a: AB::Expr, b: AB::Expr, c: AB::Expr) -> AB::Expr {
    let two: AB::Expr = AB::Expr::TWO;
    let four: AB::Expr = AB::Expr::from_u32(4);
    let ab = a.clone() * b.clone();
    let ac = a.clone() * c.clone();
    let bc = b.clone() * c.clone();
    let abc = ab.clone() * c.clone();
    a + b + c - two * (ab + ac + bc) + four * abc
}

/// `Σ` (big-sigma) per-bit polynomial: XOR of three rotations.
fn big_sigma_bit_at<AB: AirBuilder>(
    bits: &[AB::Var; WORD_BITS],
    i: usize,
    rots: [u32; 3],
) -> AB::Expr {
    xor3_expr::<AB>(
        bits[(i + rots[0] as usize) % WORD_BITS].into(),
        bits[(i + rots[1] as usize) % WORD_BITS].into(),
        bits[(i + rots[2] as usize) % WORD_BITS].into(),
    )
}

/// `σ` (small-sigma) per-bit polynomial: ROTR ⊕ ROTR ⊕ SHR.
/// `SHR^k` returns 0 for bit positions `i + k ≥ 64`.
fn small_sigma_bit_at<AB: AirBuilder>(
    bits: &[AB::Var; WORD_BITS],
    i: usize,
    rots: [u32; 2],
    shift: u32,
) -> AB::Expr {
    let r1: AB::Expr = bits[(i + rots[0] as usize) % WORD_BITS].into();
    let r2: AB::Expr = bits[(i + rots[1] as usize) % WORD_BITS].into();
    let shr: AB::Expr = if i + shift as usize >= WORD_BITS {
        AB::Expr::ZERO
    } else {
        bits[i + shift as usize].into()
    };
    xor3_expr::<AB>(r1, r2, shr)
}

/// `sum ≡ x + y + z (mod 2^64)`. Per-limb sum with explicit carries on
/// limbs 0..2; top-limb carry implicit via diff-cubic.
fn assert_add3<AB: AirBuilder>(
    builder: &mut AB,
    x: &[AB::Expr; U64_LIMBS],
    y: &[AB::Expr; U64_LIMBS],
    z: &[AB::Expr; U64_LIMBS],
    sum: &[AB::Expr; U64_LIMBS],
    carries: &[AB::Var; CARRIES_PER_ADD],
) {
    let two_16 = AB::Expr::from_u32(1u32 << 16);
    let two_17 = two_16.clone() + two_16.clone();

    let mut c_in: AB::Expr = AB::Expr::ZERO;
    for k in 0..U64_LIMBS {
        let lhs = x[k].clone() + y[k].clone() + z[k].clone() + c_in.clone();
        if k < CARRIES_PER_ADD {
            let c_out: AB::Expr = carries[k].into();
            // x_k + y_k + z_k + c_in − sum_k − 2^16 · c_out = 0
            builder.assert_zero(lhs - sum[k].clone() - two_16.clone() * c_out.clone());
            c_in = c_out;
        } else {
            // Top limb (k=3): no committed carry. Force diff_3 ∈ {0, 2^16, 2·2^16}.
            let diff = lhs - sum[k].clone();
            builder.assert_zero(
                diff.clone() * (diff.clone() - two_16.clone()) * (diff - two_17.clone()),
            );
        }
    }
}

/// `sum ≡ x + y (mod 2^64)`. Carries `∈ {0, 1}` (boolean range, separately
/// asserted in `eval_booleans`).
fn assert_add2<AB: AirBuilder>(
    builder: &mut AB,
    x: &[AB::Expr; U64_LIMBS],
    y: &[AB::Expr; U64_LIMBS],
    sum: &[AB::Expr; U64_LIMBS],
    carries: &[AB::Var; CARRIES_PER_ADD],
) {
    let two_16 = AB::Expr::from_u32(1u32 << 16);

    let mut c_in: AB::Expr = AB::Expr::ZERO;
    for k in 0..U64_LIMBS {
        let lhs = x[k].clone() + y[k].clone() + c_in.clone();
        if k < CARRIES_PER_ADD {
            let c_out: AB::Expr = carries[k].into();
            builder.assert_zero(lhs - sum[k].clone() - two_16.clone() * c_out.clone());
            c_in = c_out;
        } else {
            // Top-limb diff ∈ {0, 2^16}.
            let diff = lhs - sum[k].clone();
            builder.assert_zero(diff.clone() * (diff - two_16.clone()));
        }
    }
}

fn eval_booleans<AB: AirBuilder>(builder: &mut AB, local: &Sha512Cols<AB::Var>) {
    // Bit columns: a_chain, e_chain, w, h_out
    for chain in [&local.a_chain, &local.e_chain] {
        for entry in chain.iter() {
            for &bit in entry.iter() {
                builder.assert_bool(bit);
            }
        }
    }
    for entry in local.w.iter() {
        for &bit in entry.iter() {
            builder.assert_bool(bit);
        }
    }
    for entry in local.h_out.iter() {
        for &bit in entry.iter() {
            builder.assert_bool(bit);
        }
    }

    // add2 carries (boolean): h_out, sched_tmp, e_prime
    for entry in local.h_out_carries.iter() {
        for &c in entry.iter() {
            builder.assert_bool(c);
        }
    }
    for entry in local.sched_tmp_carries.iter() {
        for &c in entry.iter() {
            builder.assert_bool(c);
        }
    }
    for round in local.rounds.iter() {
        for &c in round.e_prime_carries.iter() {
            builder.assert_bool(c);
        }
    }

    // add3 carries (cubic c·(c−1)·(c−2) = 0): tmp1, t1, a_prime, w
    for entry in local.w_carries.iter() {
        for &c in entry.iter() {
            assert_in_0_1_2::<AB>(builder, c);
        }
    }
    for round in local.rounds.iter() {
        for &c in round.tmp1_carries.iter() {
            assert_in_0_1_2::<AB>(builder, c);
        }
        for &c in round.t1_carries.iter() {
            assert_in_0_1_2::<AB>(builder, c);
        }
        for &c in round.a_prime_carries.iter() {
            assert_in_0_1_2::<AB>(builder, c);
        }
    }
}

fn assert_in_0_1_2<AB: AirBuilder>(builder: &mut AB, c: AB::Var) {
    let c_expr: AB::Expr = c.into();
    let one = AB::Expr::ONE;
    let two = AB::Expr::TWO;
    builder.assert_zero(c_expr.clone() * (c_expr.clone() - one) * (c_expr - two));
}

fn eval_initial_state<AB: AirBuilder>(builder: &mut AB, local: &Sha512Cols<AB::Var>) {
    // a_chain[3 - i] (bit form) = H_in[i] (packed) for i ∈ {0, 1, 2, 3}.
    for i in 0..4 {
        let chain_bits = &local.a_chain[3 - i];
        for k in 0..U64_LIMBS {
            let h_packed: AB::Expr = local.h_in[i][k].into();
            let chain_packed = pack_limb_from_bits::<AB>(chain_bits, k);
            builder.assert_zero(h_packed - chain_packed);
        }
    }
    // e_chain[3 - i] (bit form) = H_in[4 + i] (packed) for i ∈ {0, 1, 2, 3}.
    for i in 0..4 {
        let chain_bits = &local.e_chain[3 - i];
        for k in 0..U64_LIMBS {
            let h_packed: AB::Expr = local.h_in[4 + i][k].into();
            let chain_packed = pack_limb_from_bits::<AB>(chain_bits, k);
            builder.assert_zero(h_packed - chain_packed);
        }
    }
}

fn eval_message_schedule<AB: AirBuilder>(builder: &mut AB, local: &Sha512Cols<AB::Var>) {
    for i in 0..SCHEDULE_EXTENSIONS {
        let t = i + BLOCK_WORDS;

        // (a) σ_0(W_{t-15}) packed equals polynomial in W_{t-15} bits.
        let w_t_15 = &local.w[t - 15];
        for k in 0..U64_LIMBS {
            let expected = pack_limb_from_bit_exprs::<AB>(k, &|bit_i| {
                small_sigma_bit_at::<AB>(w_t_15, bit_i, SMALL_SIGMA0_ROTATIONS, SMALL_SIGMA0_SHIFT)
            });
            let committed: AB::Expr = local.sched_sigma0[i][k].into();
            builder.assert_zero(committed - expected);
        }

        // (b) σ_1(W_{t-2}) packed equals polynomial in W_{t-2} bits.
        let w_t_2 = &local.w[t - 2];
        for k in 0..U64_LIMBS {
            let expected = pack_limb_from_bit_exprs::<AB>(k, &|bit_i| {
                small_sigma_bit_at::<AB>(w_t_2, bit_i, SMALL_SIGMA1_ROTATIONS, SMALL_SIGMA1_SHIFT)
            });
            let committed: AB::Expr = local.sched_sigma1[i][k].into();
            builder.assert_zero(committed - expected);
        }

        // (c) sched_tmp = σ_1(W_{t-2}) + W_{t-7}  (add2)
        let sigma1 = packed_to_expr::<AB>(&local.sched_sigma1[i]);
        let w_t_7 = pack_word::<AB>(&local.w[t - 7]);
        let sched_tmp = packed_to_expr::<AB>(&local.sched_tmp[i]);
        assert_add2::<AB>(
            builder,
            &sigma1,
            &w_t_7,
            &sched_tmp,
            &local.sched_tmp_carries[i],
        );

        // (d) W_t = sched_tmp + σ_0(W_{t-15}) + W_{t-16}  (add3)
        let sigma0 = packed_to_expr::<AB>(&local.sched_sigma0[i]);
        let w_t_16 = pack_word::<AB>(&local.w[t - 16]);
        let w_t = pack_word::<AB>(&local.w[t]);
        assert_add3::<AB>(
            builder,
            &sched_tmp,
            &sigma0,
            &w_t_16,
            &w_t,
            &local.w_carries[i],
        );
    }
}

fn eval_compression<AB: AirBuilder>(builder: &mut AB, local: &Sha512Cols<AB::Var>) {
    for t in 0..NUM_COMPRESSION_ROUNDS {
        let round = &local.rounds[t];

        // Working-variable bit slices, per §4.4.
        let a_bits = &local.a_chain[t + 3];
        let b_bits = &local.a_chain[t + 2];
        let c_bits = &local.a_chain[t + 1];
        let d_bits = &local.a_chain[t];
        let e_bits = &local.e_chain[t + 3];
        let f_bits = &local.e_chain[t + 2];
        let g_bits = &local.e_chain[t + 1];
        let h_bits = &local.e_chain[t];

        // (a) Σ_1(e) packed.
        for k in 0..U64_LIMBS {
            let expected = pack_limb_from_bit_exprs::<AB>(k, &|bit_i| {
                big_sigma_bit_at::<AB>(e_bits, bit_i, BIG_SIGMA1_ROTATIONS)
            });
            let committed: AB::Expr = round.sigma1_e[k].into();
            builder.assert_zero(committed - expected);
        }

        // (b) Ch(e, f, g) packed. Per-bit: ch_i = e·f + (1−e)·g  =  e·f + g − e·g. Degree 2.
        for k in 0..U64_LIMBS {
            let expected = pack_limb_from_bit_exprs::<AB>(k, &|bit_i| {
                let e: AB::Expr = e_bits[bit_i].into();
                let f: AB::Expr = f_bits[bit_i].into();
                let g: AB::Expr = g_bits[bit_i].into();
                e.clone() * f - e * g.clone() + g
            });
            let committed: AB::Expr = round.ch[k].into();
            builder.assert_zero(committed - expected);
        }

        // (c) tmp_1 = h + Σ_1(e) + Ch  (add3)
        let h_packed = pack_word::<AB>(h_bits);
        let sigma1_e = packed_to_expr::<AB>(&round.sigma1_e);
        let ch = packed_to_expr::<AB>(&round.ch);
        let tmp1 = packed_to_expr::<AB>(&round.tmp1);
        assert_add3::<AB>(
            builder,
            &h_packed,
            &sigma1_e,
            &ch,
            &tmp1,
            &round.tmp1_carries,
        );

        // (d) T_1 = tmp_1 + K_t + W_t  (add3). K_t is a constant.
        let k_packed: [AB::Expr; U64_LIMBS] = core::array::from_fn(|limb_idx| {
            let limb = (SHA512_K[t] >> (16 * limb_idx)) & 0xFFFF;
            AB::Expr::from_u32(limb as u32)
        });
        let w_t = pack_word::<AB>(&local.w[t]);
        let t1 = packed_to_expr::<AB>(&round.t1);
        assert_add3::<AB>(builder, &tmp1, &k_packed, &w_t, &t1, &round.t1_carries);

        // (e) Σ_0(a) packed.
        for k in 0..U64_LIMBS {
            let expected = pack_limb_from_bit_exprs::<AB>(k, &|bit_i| {
                big_sigma_bit_at::<AB>(a_bits, bit_i, BIG_SIGMA0_ROTATIONS)
            });
            let committed: AB::Expr = round.sigma0_a[k].into();
            builder.assert_zero(committed - expected);
        }

        // (f) Maj(a, b, c) packed. Per-bit: maj_i = ab + ac + bc − 2abc. Degree 3.
        for k in 0..U64_LIMBS {
            let expected = pack_limb_from_bit_exprs::<AB>(k, &|bit_i| {
                let a: AB::Expr = a_bits[bit_i].into();
                let b: AB::Expr = b_bits[bit_i].into();
                let c: AB::Expr = c_bits[bit_i].into();
                let ab = a.clone() * b.clone();
                let ac = a.clone() * c.clone();
                let bc = b.clone() * c.clone();
                let abc = ab.clone() * c.clone();
                let two = AB::Expr::TWO;
                ab + ac + bc - two * abc
            });
            let committed: AB::Expr = round.maj[k].into();
            builder.assert_zero(committed - expected);
        }

        // (g) a' = T_1 + Σ_0(a) + Maj  (add3); output is `pack_word(a_chain[t+4])`.
        let sigma0_a = packed_to_expr::<AB>(&round.sigma0_a);
        let maj = packed_to_expr::<AB>(&round.maj);
        let a_prime = pack_word::<AB>(&local.a_chain[t + 4]);
        assert_add3::<AB>(
            builder,
            &t1,
            &sigma0_a,
            &maj,
            &a_prime,
            &round.a_prime_carries,
        );

        // (h) e' = d + T_1  (add2); output is `pack_word(e_chain[t+4])`.
        let d_packed = pack_word::<AB>(d_bits);
        let e_prime = pack_word::<AB>(&local.e_chain[t + 4]);
        assert_add2::<AB>(builder, &d_packed, &t1, &e_prime, &round.e_prime_carries);
    }
}

fn eval_finalization<AB: AirBuilder>(builder: &mut AB, local: &Sha512Cols<AB::Var>) {
    for i in 0..STATE_WORDS {
        // Final-var location per spec §5.6.
        let final_bits = if i < 4 {
            &local.a_chain[CHAIN_LEN - 1 - i]
        } else {
            &local.e_chain[CHAIN_LEN - 1 - (i - 4)]
        };
        let h_in = packed_to_expr::<AB>(&local.h_in[i]);
        let final_packed = pack_word::<AB>(final_bits);
        let h_out = pack_word::<AB>(&local.h_out[i]);
        assert_add2::<AB>(
            builder,
            &h_in,
            &final_packed,
            &h_out,
            &local.h_out_carries[i],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_baby_bear::BabyBear;
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::dense::RowMajorMatrix;

    use crate::sha512_air::constants::SHA512_IV;
    use crate::sha512_air::generation::fill_row;

    /// FIPS 180-4 padded "abc" block (1024 bits, big-endian-encoded).
    const ABC_BLOCK: [u64; BLOCK_WORDS] = [
        0x6162638000000000,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0x0000000000000018,
    ];

    /// Padded empty string.
    const EMPTY_BLOCK: [u64; BLOCK_WORDS] = [
        0x8000000000000000,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];

    /// Build a minimal-height (one-row) BabyBear trace for the given inputs.
    fn make_trace(h_in: [u64; STATE_WORDS], block: [u64; BLOCK_WORDS]) -> RowMajorMatrix<BabyBear> {
        let mut row = vec![BabyBear::ZERO; NUM_SHA512_COLS];
        fill_row::<BabyBear>(h_in, block, &mut row);
        // p3_uni_stark requires a power-of-two row count; pad by repeating
        // the same valid row (the AIR has no transition constraints, so
        // each row is independently valid).
        let mut all = row.clone();
        all.extend(row);
        RowMajorMatrix::new(all, NUM_SHA512_COLS)
    }

    /// Run `p3_uni_stark::check_constraints` against a fresh trace and
    /// assert no constraint fires. The "constraints accept the honest
    /// witness" smoke test for this module.
    fn assert_constraints_accept(trace: RowMajorMatrix<BabyBear>) {
        use p3_air::check_constraints;
        check_constraints(&Sha512Air, &trace, &[]);
    }

    #[test]
    fn constraints_accept_abc_witness() {
        let trace = make_trace(SHA512_IV, ABC_BLOCK);
        assert_constraints_accept(trace);
    }

    #[test]
    fn constraints_accept_witness_empty_message() {
        let trace = make_trace(SHA512_IV, EMPTY_BLOCK);
        assert_constraints_accept(trace);
    }

    /// Make sure the trace size matches the column count expectation.
    /// A drift between `NUM_SHA512_COLS` and `make_trace`'s row width
    /// would cause `check_constraints` to either panic or silently pass
    /// nonsense.
    #[test]
    fn trace_width_equals_num_cols() {
        let trace = make_trace(SHA512_IV, EMPTY_BLOCK);
        use p3_matrix::Matrix;
        assert_eq!(trace.width(), NUM_SHA512_COLS);
        assert_eq!(trace.height(), 2); // two rows after pad
    }
}
