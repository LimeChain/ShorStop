//! `Slip10HmacAir` — the per-compression layer of SLIP-0010 derivation
//! for Ed25519. Spec source: `docs/pipeline-spec.md` §6.3.3 (and §8 for
//! the orchestrator that sits above this).
//!
//! SLIP-0010 derives a child Ed25519 private key by chaining HMACs:
//!
//!   master:    HMAC(key="ed25519 seed",         msg=seed)            (64-byte msg)
//!   step k>0:  HMAC(key=step_{k-1}.out_chain,   msg=0x00 || priv || index)  (37-byte msg)
//!
//! Solana's BIP-44 / SLIP-0044 path is `m/44'/501'/0'/0'` — 4 hardened
//! steps after the master. **Total: 5 HMACs × 4 SHA-512 compressions
//! per HMAC = 20 compression rows**. Padded to 32 = 2^5 (the next
//! power of two for the FRI minimum, and a clean boundary so the
//! sender's 32-send instance pairs cheaply on the
//! `sha512_compressions` bus — see `feedback_split_sender_pow2`).
//!
//! ### Scope split (Phase 2d vs Phase 4)
//!
//! This AIR is intentionally **minimal**: per row it commits the
//! `(h_in_packed, block_bits, h_out_bits)` triple and registers a
//! single LogUp `Receive` on `sha512_compressions`, gated by an
//! `is_real_row` preprocessed selector. It does **not** enforce any
//! HMAC-structure or cross-step constraints — those land in
//! `slip10_air` (Phase 4) which owns the (key, msg, priv, chain) per
//! step and binds them across rows / steps.
//!
//! Why this split: SLIP-0010's chaining rules are orchestration logic
//! (per-step key construction, path index encoding, master key
//! constant), not HMAC mechanics. Splitting them keeps each AIR's
//! soundness review surface tight, mirrors the
//! `Pbkdf2HmacAir` ↔ (future) `Pbkdf2Air` separation, and matches the
//! spec's stated rationale (§3.2).
//!
//! Trace shape (`SLIP10_TRACE_HEIGHT` = 32 rows, 20 real + 12 padding):
//!
//!   row 0 : step 0 ipad-pre   row 8 : step 2 ipad-pre   ...
//!   row 1 : step 0 opad-pre   row 9 : step 2 opad-pre
//!   row 2 : step 0 inner      row 10: step 2 inner
//!   row 3 : step 0 outer      row 11: step 2 outer
//!   row 4 : step 1 ipad-pre   ...
//!   ...                       row 19: step 4 outer
//!   row 20..31: padding       (is_real_row = 0, gated out of bus)
//!
//! Per-row committed columns (~1568 cells):
//!
//!   - `h_in_packed`:  32 × 16-bit limbs (low-first per word). Varies
//!     by row role (SHA512_IV for ipad/opad-pre, ipad_state /
//!     opad_state for inner / outer). Phase 4 binds these per-step.
//!   - `block_bits`:   1024 bits in **byte-flat** layout (128-byte
//!     SHA-512 input block). Phase 4 binds these to the
//!     role-appropriate `K' ⊕ ipad / opad / padded msg`.
//!   - `h_out_bits`:   512 bits in **word-flat** layout matching
//!     `Sha512Cols::h_out`.
//!
//! Per-row preprocessed columns:
//!
//!   - `is_real_row`:  1 on rows 0..20, 0 on padding (gates LogUp
//!     multiplicity).

use core::borrow::{Borrow, BorrowMut};
use core::mem::size_of;

use p3_air::symbolic::{AirLayout, SymbolicAirBuilder};
use p3_air::{Air, AirBuilder, BaseAir, SymbolicExpression, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::lookup_traits::{Direction, Kind, Lookup};
use p3_lookup::LookupAir;
use p3_matrix::dense::RowMajorMatrix;

use crate::hmac_air::helpers::{
    compression_tuple, BLOCK_BIT_COUNT_BYTE_FLAT, H_IN_LIMB_COUNT, H_OUT_BIT_COUNT,
};
use crate::sha512_air::constants::{
    SHA512_COMPRESSIONS_BUS_NAME, STATE_WORDS, U64_LIMBS, WORD_BITS,
};

// ── Trace shape constants ──────────────────────────────────────────────

/// Number of derivation steps for the Solana path `m/44'/501'/0'/0'`:
/// 1 master + 4 hardened path steps.
pub const NUM_SLIP10_STEPS: usize = 5;

/// Each HMAC is 4 compressions: ipad-pre, opad-pre, inner, outer.
pub const ROWS_PER_HMAC: usize = 4;

/// Real (non-padding) row count: `NUM_SLIP10_STEPS * ROWS_PER_HMAC`.
pub const NUM_REAL_SLIP10_ROWS: usize = NUM_SLIP10_STEPS * ROWS_PER_HMAC;

/// Padded trace height — the next power of two ≥ `NUM_REAL_SLIP10_ROWS`.
/// 20 → 32, giving 12 padding rows that the `is_real_row` selector
/// gates out of the LogUp bus.
pub const SLIP10_TRACE_HEIGHT: usize = NUM_REAL_SLIP10_ROWS.next_power_of_two();

// ── Main-trace columns ────────────────────────────────────────────────

#[repr(C)]
pub struct Slip10HmacCols<T> {
    /// Compression input chaining state, 16-bit-limb-packed (low-first).
    pub h_in_packed: [[T; U64_LIMBS]; STATE_WORDS],
    /// SHA-512 input block as **byte-flat** bits
    /// (`block_bits[byte_idx * 8 + bit_in_byte]`, LSB-first within byte).
    /// Mirrors the existing `Sha512Cols::w` semantics in byte-stream
    /// form so the orchestrator can constrain it directly from the
    /// per-step `K' ⊕ ipad / opad / padded_msg` byte sequences.
    pub block_bits: [T; BLOCK_BIT_COUNT_BYTE_FLAT],
    /// Compression output state in **word-flat** layout matching
    /// `Sha512Cols::h_out`.
    pub h_out_bits: [[T; WORD_BITS]; STATE_WORDS],
}

pub const NUM_SLIP10_HMAC_COLS: usize = size_of::<Slip10HmacCols<u8>>();

impl<T> Borrow<Slip10HmacCols<T>> for [T] {
    fn borrow(&self) -> &Slip10HmacCols<T> {
        debug_assert_eq!(self.len(), NUM_SLIP10_HMAC_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to::<Slip10HmacCols<T>>() };
        debug_assert!(prefix.is_empty(), "alignment mismatch");
        debug_assert!(suffix.is_empty(), "alignment mismatch");
        debug_assert_eq!(shorts.len(), 1);
        &shorts[0]
    }
}

impl<T> BorrowMut<Slip10HmacCols<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut Slip10HmacCols<T> {
        debug_assert_eq!(self.len(), NUM_SLIP10_HMAC_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to_mut::<Slip10HmacCols<T>>() };
        debug_assert!(prefix.is_empty(), "alignment mismatch");
        debug_assert!(suffix.is_empty(), "alignment mismatch");
        debug_assert_eq!(shorts.len(), 1);
        &mut shorts[0]
    }
}

// ── Preprocessed-trace columns ─────────────────────────────────────────

#[repr(C)]
pub struct Slip10HmacPreprocessedCols<T> {
    /// 1 on the 20 real compression rows, 0 on the 12 padding rows.
    /// Gates LogUp multiplicity.
    pub is_real_row: T,
}

pub const NUM_SLIP10_HMAC_PREPROCESSED_COLS: usize =
    size_of::<Slip10HmacPreprocessedCols<u8>>();

impl<T> Borrow<Slip10HmacPreprocessedCols<T>> for [T] {
    fn borrow(&self) -> &Slip10HmacPreprocessedCols<T> {
        debug_assert_eq!(self.len(), NUM_SLIP10_HMAC_PREPROCESSED_COLS);
        let (prefix, shorts, suffix) =
            unsafe { self.align_to::<Slip10HmacPreprocessedCols<T>>() };
        debug_assert!(prefix.is_empty(), "alignment mismatch");
        debug_assert!(suffix.is_empty(), "alignment mismatch");
        debug_assert_eq!(shorts.len(), 1);
        &shorts[0]
    }
}

// ── The AIR ────────────────────────────────────────────────────────────

#[derive(Clone, Default, Debug)]
pub struct Slip10HmacAir {
    num_lookups: usize,
}

impl<F: PrimeCharacteristicRing + Clone + Send + Sync> BaseAir<F> for Slip10HmacAir {
    fn width(&self) -> usize {
        NUM_SLIP10_HMAC_COLS
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        // Bool checks (deg 1) + LogUp (deg 2 with deg-1 multiplicity).
        Some(3)
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let mut values = vec![F::ZERO; SLIP10_TRACE_HEIGHT * NUM_SLIP10_HMAC_PREPROCESSED_COLS];
        for row_index in 0..NUM_REAL_SLIP10_ROWS {
            values[row_index * NUM_SLIP10_HMAC_PREPROCESSED_COLS] = F::ONE;
        }
        Some(RowMajorMatrix::new(
            values,
            NUM_SLIP10_HMAC_PREPROCESSED_COLS,
        ))
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        Vec::new()
    }

    fn num_public_values(&self) -> usize {
        // Phase 2d: no public values yet. Phase 4's `slip10_air`
        // exposes `priv_packed` (32 × 8-bit limbs) by reading from
        // step 4's outer row's `h_out_bits` — through this AIR's bus
        // binding, but committed in `slip10_air`, not here.
        0
    }
}

impl<AB: AirBuilder> Air<AB> for Slip10HmacAir
where
    AB::F: Clone + Send + Sync,
{
    fn eval(&self, builder: &mut AB) {
        // Snapshot pattern (consistent with Pbkdf2HmacAir / HmacKeyschedAir).
        let main_window = builder.main();
        let local: &Slip10HmacCols<AB::Var> = (*main_window.current_slice()).borrow();

        let block_bits_local = local.block_bits;
        let h_out_bits_local = local.h_out_bits;

        // Boolean range checks on the primitive bit columns. `h_in_packed`
        // is range-checked by the LogUp bus binding (the SHA-512 sender
        // commits its `h_in` cells as 16-bit limbs that fit in BabyBear
        // — multiset equality drags that property over).
        for &bit in block_bits_local.iter() {
            builder.assert_bool(bit);
        }
        for word in h_out_bits_local.iter() {
            for &bit in word.iter() {
                builder.assert_bool(bit);
            }
        }

        // No HMAC-structure or cross-step constraints in this AIR by
        // design — Phase 4's `slip10_air` orchestrator owns those. See
        // module-level docs for the scope split.
    }
}

impl<F: Field> LookupAir<F> for Slip10HmacAir {
    fn add_lookup_columns(&mut self) -> Vec<usize> {
        let new_index = self.num_lookups;
        self.num_lookups += 1;
        vec![new_index]
    }

    fn get_lookups(&mut self) -> Vec<Lookup<F>> {
        self.num_lookups = 0;

        let symbolic_builder = SymbolicAirBuilder::<F>::new(AirLayout {
            main_width: NUM_SLIP10_HMAC_COLS,
            preprocessed_width: NUM_SLIP10_HMAC_PREPROCESSED_COLS,
            ..Default::default()
        });
        let main_window = symbolic_builder.main();
        let main_local: &Slip10HmacCols<_> = (*main_window.current_slice()).borrow();
        let preprocessed_window = symbolic_builder.preprocessed();
        let preprocessed_local: &Slip10HmacPreprocessedCols<_> =
            (*preprocessed_window.current_slice()).borrow();

        // h_in_limbs: 32 cells in canonical order
        // (`h_in_packed[word][limb]`).
        let mut h_in_limbs: Vec<SymbolicExpression<F>> = Vec::with_capacity(H_IN_LIMB_COUNT);
        for word_index in 0..STATE_WORDS {
            for limb_index in 0..U64_LIMBS {
                h_in_limbs.push(main_local.h_in_packed[word_index][limb_index].into());
            }
        }

        // block_bits: 1024 cells in byte-flat layout. The
        // `compression_tuple` helper expects WORD-flat layout, so we
        // translate index-by-index here.
        //   word-flat index (w, b) → byte_in_word = 7 - b/8;
        //                            bit_in_byte  = b % 8
        //   byte-flat index = (w * 8 + byte_in_word) * 8 + bit_in_byte
        let mut block_bits_word_flat: Vec<SymbolicExpression<F>> =
            Vec::with_capacity(crate::hmac_air::helpers::BLOCK_BIT_COUNT_WORD_FLAT);
        for word_index in 0..crate::sha512_air::constants::BLOCK_WORDS {
            for bit_in_word in 0..WORD_BITS {
                let byte_in_word = 7 - bit_in_word / 8;
                let byte_idx = word_index * 8 + byte_in_word;
                let bit_in_byte = bit_in_word % 8;
                block_bits_word_flat
                    .push(main_local.block_bits[byte_idx * 8 + bit_in_byte].into());
            }
        }

        // h_out_bits in word-flat — matches `Sha512Cols::h_out`.
        let mut h_out_bits_exprs: Vec<SymbolicExpression<F>> =
            Vec::with_capacity(H_OUT_BIT_COUNT);
        for word_index in 0..STATE_WORDS {
            for bit_in_word in 0..WORD_BITS {
                h_out_bits_exprs.push(main_local.h_out_bits[word_index][bit_in_word].into());
            }
        }

        let tuple =
            compression_tuple::<F>(&h_in_limbs, &block_bits_word_flat, &h_out_bits_exprs);

        let multiplicity: SymbolicExpression<F> = preprocessed_local.is_real_row.into();
        let lookup_inputs = [(tuple, multiplicity, Direction::Receive)];
        vec![LookupAir::register_lookup(
            self,
            Kind::Global(SHA512_COMPRESSIONS_BUS_NAME.to_string()),
            &lookup_inputs,
        )]
    }
}

// ── Trace generation ──────────────────────────────────────────────────

/// One compression input tuple: the (h_in, full 128-byte block, h_out)
/// that this row claims to bind on the bus. The Phase 4 orchestrator
/// will compute these from the (key, msg, prev_step_outputs) chain;
/// for Phase 2d test scaffolding the caller passes them directly.
#[derive(Clone, Copy, Debug)]
pub struct Slip10CompressionInput {
    pub h_in_words: [u64; STATE_WORDS],
    pub block_bytes: [u8; 128],
    pub h_out_bytes: [u8; 64],
}

/// Generate the Slip10HmacAir trace from the 20 ordered compression
/// inputs. Each input becomes one row; padding rows get the row-0
/// inputs replicated (consistent with `Sha512Air`'s padding policy)
/// — the `is_real_row` selector gates them out of the bus.
///
/// This generator does **no** HMAC-structure validation: it trusts
/// the caller to feed coherent compressions. For Phase 2d tests, the
/// caller computes the chain off-circuit using a reference HMAC.
pub fn generate_slip10_hmac_trace<F: PrimeField64>(
    inputs: [Slip10CompressionInput; NUM_REAL_SLIP10_ROWS],
) -> RowMajorMatrix<F> {
    let mut values = vec![F::ZERO; SLIP10_TRACE_HEIGHT * NUM_SLIP10_HMAC_COLS];

    for row_index in 0..NUM_REAL_SLIP10_ROWS {
        fill_slip10_row::<F>(
            &mut values[row_index * NUM_SLIP10_HMAC_COLS
                ..(row_index + 1) * NUM_SLIP10_HMAC_COLS],
            &inputs[row_index],
        );
    }
    // Padding rows: replicate row 0 verbatim (so bool checks pass; the
    // `is_real_row` preprocessed selector blocks them on the bus).
    for row_index in NUM_REAL_SLIP10_ROWS..SLIP10_TRACE_HEIGHT {
        let (head, tail) = values.split_at_mut(row_index * NUM_SLIP10_HMAC_COLS);
        let row_0_slice = &head[0..NUM_SLIP10_HMAC_COLS];
        tail[0..NUM_SLIP10_HMAC_COLS].copy_from_slice(row_0_slice);
    }

    RowMajorMatrix::new(values, NUM_SLIP10_HMAC_COLS)
}

fn fill_slip10_row<F: PrimeField64>(row_slice: &mut [F], input: &Slip10CompressionInput) {
    let cols: &mut Slip10HmacCols<F> = row_slice.borrow_mut();

    // h_in_packed: 16-bit limbs, low-first per word.
    for word_index in 0..STATE_WORDS {
        for limb_index in 0..U64_LIMBS {
            let limb_value = (input.h_in_words[word_index] >> (limb_index * 16)) & 0xFFFF;
            cols.h_in_packed[word_index][limb_index] = F::from_u64(limb_value);
        }
    }

    // block_bits: byte-flat, LSB-first within each byte.
    for byte_index in 0..128 {
        let byte_value = input.block_bytes[byte_index];
        for bit_in_byte in 0..8 {
            let bit_value = ((byte_value >> bit_in_byte) & 1) as u64;
            cols.block_bits[byte_index * 8 + bit_in_byte] = F::from_u64(bit_value);
        }
    }

    // h_out_bits: word-flat, LSB-first within each 64-bit word
    // (matches `Sha512Cols::h_out`'s layout and the bit-flat
    // assumption of `compression_tuple`).
    for word_index in 0..STATE_WORDS {
        let mut word_bytes = [0u8; 8];
        word_bytes.copy_from_slice(&input.h_out_bytes[word_index * 8..(word_index + 1) * 8]);
        let word_value = u64::from_be_bytes(word_bytes);
        for bit_in_word in 0..WORD_BITS {
            let bit_value = ((word_value >> bit_in_word) & 1) as u64;
            cols.h_out_bits[word_index][bit_in_word] = F::from_u64(bit_value);
        }
    }
}
