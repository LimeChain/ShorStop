//! Shared helpers for the batched Ed25519 + RangeCheckU16 prove/verify
//! path. Used by integration tests AND by the production
//! `crate::bip39_to_solana::prove` chain proof.
//!
//! Two helpers are factored out:
//!
//!   - [`extract_all_range_check_send_events`] walks an ed25519 trace
//!     and reproduces the exact `LookupAir::Send` set so the receive
//!     side (range-check multiplicities) can be built from it.
//!   - [`build_batched_inputs`] composes the two AIRs, generates both
//!     traces, and packages the public values for `prove_batch` /
//!     `verify_batch`.

use core::borrow::Borrow;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;

use crate::batched_air::BatchedAir;
use crate::ed25519_air::air::{Ed25519Air, NUM_PUBLIC_VALUES, TOTAL_RANGE_CHECK_SENDS_PER_ROW};
use crate::ed25519_air::columns::{Ed25519Cols, NUM_ED25519_COLS};
use crate::ed25519_air::constants::{LIMB_BASE, NUM_LIMBS};
use crate::ed25519_air::generation::generate_trace as generate_ed25519_trace;
use crate::ed25519_air::mul_witness::{NUM_LINEAR_CARRY_CELLS, NUM_MUL_CARRY_CELLS};
use crate::ed25519_air::point::PointRepresentation;
use crate::range_check_u16_air::air::RangeCheckU16Air;
use crate::range_check_u16_air::generation::generate_trace as generate_range_check_trace;
use crate::Val;

/// Aggregate output of [`build_batched_inputs`].
///
/// Owning the `airs` here lets callers pass a `&mut` slice to
/// `ProverData::from_airs_and_degrees` (which mutates lookup-column
/// metadata) without juggling temporaries at the call site. The
/// `final_accumulator` field is exposed so RFC-vector tests can
/// cross-check the trace's final point against an external public-key
/// without regenerating the trace.
pub(crate) struct BatchedInputs {
    pub(crate) airs: [BatchedAir; 2],
    pub(crate) ed25519_trace: p3_matrix::dense::RowMajorMatrix<Val>,
    pub(crate) range_check_trace: p3_matrix::dense::RowMajorMatrix<Val>,
    pub(crate) ed25519_public_values: Vec<Val>,
    pub(crate) final_accumulator: PointRepresentation,
}

/// Walk the ed25519 trace and collect every value the AIR's `LookupAir`
/// `Send`s to the global `u16_range` bus, in `Lookup` order, into a
/// flat `Vec<u16>`. The receive side counts each value's frequency to
/// build the range-check multiplicity column.
///
/// Per-row send categories (matches `Ed25519Air::get_lookups` ordering):
///
///   - Accumulator coords $(X, Y, Z, T)$ — `NUM_LIMBS` limbs each.
///   - Selected table operands (three arrays).
///   - Pre-mul reduced sub-operands `y_minus_x_reduced`, `y_plus_x_reduced`.
///   - HWCD intermediates $A, B, C, D, E, F, G, H$.
///   - 7 mul quotient limb arrays (input + output muls).
///   - 7 mul carry-cell arrays, offset-shifted into `[0, 2^MUL_CARRY_RANGE_BITS)`.
///   - 7 linear add/sub carry-cell arrays, offset-shifted.
///
/// Every byte limb emits its raw value and `256 * value`. Carries emit only
/// their raw shifted value.
/// Plus 96 once-per-proof public bytes (x_A, y_A, scalar_packed), each
/// with raw and scaled events, gated by the `is_public_value_send_row` indicator
/// to fire only at row `LAST_ROW_INDEX`. Receive side counts these
/// with both events into the multiplicity column.
pub(crate) fn extract_all_range_check_send_events(
    trace: &p3_matrix::dense::RowMajorMatrix<Val>,
    final_accumulator: &PointRepresentation,
    scalar_bytes: &[u8; 32],
) -> Vec<u16> {
    extract_range_check_send_events(trace, final_accumulator, Some(scalar_bytes))
}

/// Private mode has only the affine-coordinate public range events.
pub(crate) fn extract_private_range_check_send_events(
    trace: &RowMajorMatrix<Val>,
    final_accumulator: &PointRepresentation,
) -> Vec<u16> {
    extract_range_check_send_events(trace, final_accumulator, None)
}

fn extract_range_check_send_events(
    trace: &RowMajorMatrix<Val>,
    final_accumulator: &PointRepresentation,
    scalar_bytes: Option<&[u8; 32]>,
) -> Vec<u16> {
    let public_value_count = 64 + if scalar_bytes.is_some() { 32 } else { 0 };
    let row_count = trace.height();
    let mut events: Vec<u16> =
        Vec::with_capacity(row_count * TOTAL_RANGE_CHECK_SENDS_PER_ROW + 2 * public_value_count);

    // Checked conversion is required in release builds too: truncating a
    // malformed field value would build a different receive-side multiset.
    let push_u16_cell = |events: &mut Vec<u16>, val: Val| {
        events.push(
            u16::try_from(val.as_canonical_u32())
                .expect("range-check event is outside the u16 table"),
        );
    };
    let push_limb_cell = |events: &mut Vec<u16>, val: Val| {
        push_u16_cell(events, val);
        push_u16_cell(events, val * Val::from_u64(LIMB_BASE));
    };
    let push_shifted_carry_cell = |events: &mut Vec<u16>, val: Val| {
        push_u16_cell(events, val);
    };

    for row_index in 0..row_count {
        let row_slice: &[Val] =
            &trace.values[row_index * NUM_ED25519_COLS..(row_index + 1) * NUM_ED25519_COLS];
        let columns: &Ed25519Cols<Val> = row_slice.borrow();

        // Accumulator coordinates.
        for limb_index in 0..NUM_LIMBS {
            for limb_value in [
                columns.accumulator_x[limb_index],
                columns.accumulator_y[limb_index],
                columns.accumulator_z[limb_index],
                columns.accumulator_t[limb_index],
            ] {
                push_limb_cell(&mut events, limb_value);
            }
        }
        // Selected table operands.
        for limb_index in 0..NUM_LIMBS {
            for limb_value in [
                columns.muxed_table_y_minus_x[limb_index],
                columns.muxed_table_y_plus_x[limb_index],
                columns.muxed_table_two_d_xy[limb_index],
            ] {
                push_limb_cell(&mut events, limb_value);
            }
        }
        // Pre-mul reduced sub-operands.
        for limb_index in 0..NUM_LIMBS {
            push_limb_cell(&mut events, columns.y_minus_x_reduced[limb_index]);
            push_limb_cell(&mut events, columns.y_plus_x_reduced[limb_index]);
        }
        // HWCD intermediates A..H.
        for limb_index in 0..NUM_LIMBS {
            for hwcd_value in [
                columns.hwcd_a[limb_index],
                columns.hwcd_b[limb_index],
                columns.hwcd_c[limb_index],
                columns.hwcd_d[limb_index],
                columns.hwcd_e[limb_index],
                columns.hwcd_f[limb_index],
                columns.hwcd_g[limb_index],
                columns.hwcd_h[limb_index],
            ] {
                push_limb_cell(&mut events, hwcd_value);
            }
        }
        // Mul quotient limbs.
        for limb_index in 0..NUM_LIMBS {
            for quotient_value in [
                columns.mul_a_quotient[limb_index],
                columns.mul_b_quotient[limb_index],
                columns.mul_c_quotient[limb_index],
                columns.mul_xprime_quotient[limb_index],
                columns.mul_yprime_quotient[limb_index],
                columns.mul_zprime_quotient[limb_index],
                columns.mul_tprime_quotient[limb_index],
            ] {
                push_limb_cell(&mut events, quotient_value);
            }
        }
        // Mul carry cells (offset-shifted).
        for carry_cell_index in 0..NUM_MUL_CARRY_CELLS {
            for carry_value in [
                columns.mul_a_carry[carry_cell_index],
                columns.mul_b_carry[carry_cell_index],
                columns.mul_c_carry[carry_cell_index],
                columns.mul_xprime_carry[carry_cell_index],
                columns.mul_yprime_carry[carry_cell_index],
                columns.mul_zprime_carry[carry_cell_index],
                columns.mul_tprime_carry[carry_cell_index],
            ] {
                push_shifted_carry_cell(&mut events, carry_value);
            }
        }
        // Linear add/sub carry cells (offset-shifted).
        for carry_cell_index in 0..NUM_LINEAR_CARRY_CELLS {
            for carry_value in [
                columns.linear_y_minus_x_carry[carry_cell_index],
                columns.linear_y_plus_x_carry[carry_cell_index],
                columns.linear_d_carry[carry_cell_index],
                columns.linear_e_carry[carry_cell_index],
                columns.linear_f_carry[carry_cell_index],
                columns.linear_g_carry[carry_cell_index],
                columns.linear_h_carry[carry_cell_index],
            ] {
                push_shifted_carry_cell(&mut events, carry_value);
            }
        }
    }
    debug_assert_eq!(
        events.len(),
        row_count * TOTAL_RANGE_CHECK_SENDS_PER_ROW,
        "per-row extracted send-event count must match TOTAL_RANGE_CHECK_SENDS_PER_ROW × rows"
    );

    // Public-value sends (96 bytes, two events each, once per proof). Order
    // matches `Ed25519Air::get_lookups`: x_A limbs, y_A limbs, then
    // scalar_packed bytes (Phase 5 addition that binds the scalar to
    // upstream `priv_packed` via the AIR's `scalar_byte_accumulator`).
    let (x_affine, y_affine) = final_accumulator.to_affine();
    for &limb_value in x_affine.limbs().iter() {
        push_limb_cell(&mut events, Val::from_u64(limb_value as u64));
    }
    for &limb_value in y_affine.limbs().iter() {
        push_limb_cell(&mut events, Val::from_u64(limb_value as u64));
    }
    for &byte_value in scalar_bytes.into_iter().flatten() {
        push_limb_cell(&mut events, Val::from_u64(byte_value as u64));
    }
    debug_assert_eq!(
        events.len(),
        row_count * TOTAL_RANGE_CHECK_SENDS_PER_ROW + 2 * public_value_count,
        "total event count must include raw and scaled sends for 96 public bytes"
    );

    events
}

/// Build the two STARK instances for a batched ed25519 + range-check
/// proof of one fixed-base scalar multiplication.
pub(crate) fn build_batched_inputs(scalar_bytes: &[u8; 32]) -> BatchedInputs {
    build_inputs(scalar_bytes, false)
}

pub(crate) fn build_private_inputs(scalar_bytes: &[u8; 32]) -> BatchedInputs {
    build_inputs(scalar_bytes, true)
}

fn build_inputs(scalar_bytes: &[u8; 32], private: bool) -> BatchedInputs {
    let (ed25519_trace, final_accumulator) = generate_ed25519_trace::<Val>(scalar_bytes);
    let send_events = if private {
        extract_private_range_check_send_events(&ed25519_trace, &final_accumulator)
    } else {
        extract_all_range_check_send_events(&ed25519_trace, &final_accumulator, scalar_bytes)
    };
    let range_check_trace = generate_range_check_trace::<Val>(&send_events);

    // Public values for the Ed25519 instance: laid out as
    //   [x_A (32 × 8-bit) || y_A (32 × 8-bit) || scalar_packed (32 × 8-bit)]
    // per the post-Phase-5 PV schema. `scalar_packed` is the byte-flat
    // little-endian encoding of the scalar bytes (== `scalar_bytes`),
    // bound to per-row scalar_bit cells via `evaluate_scalar_byte_accumulator`.
    let (x_affine, y_affine) = final_accumulator.to_affine();
    let mut ed25519_public_values: Vec<Val> = Vec::with_capacity(NUM_PUBLIC_VALUES);
    for &limb_value in x_affine.limbs().iter() {
        ed25519_public_values.push(Val::from_u64(limb_value as u64));
    }
    for &limb_value in y_affine.limbs().iter() {
        ed25519_public_values.push(Val::from_u64(limb_value as u64));
    }
    if !private {
        for &byte_value in scalar_bytes.iter() {
            ed25519_public_values.push(Val::from_u64(byte_value as u64));
        }
    }
    assert_eq!(
        ed25519_public_values.len(),
        if private { 64 } else { NUM_PUBLIC_VALUES }
    );

    let airs = [
        BatchedAir::Ed25519(if private {
            Ed25519Air::new_private()
        } else {
            Ed25519Air::default()
        }),
        BatchedAir::RangeCheckU16(RangeCheckU16Air::default()),
    ];
    BatchedInputs {
        airs,
        ed25519_trace,
        range_check_trace,
        ed25519_public_values,
        final_accumulator,
    }
}

#[cfg(test)]
mod byte_range_tests {
    use super::*;
    use crate::lookup_compat::LookupAir;
    use core::borrow::BorrowMut;
    use p3_air::{BaseEntry, BaseLeaf, SymbolicExpression};
    use p3_matrix::dense::RowMajorMatrix;

    fn evaluate(expr: &SymbolicExpression<Val>, main: &[Val], public: &[Val]) -> Val {
        match expr {
            SymbolicExpression::Leaf(BaseLeaf::Constant(value)) => *value,
            SymbolicExpression::Leaf(BaseLeaf::Variable(variable)) => match variable.entry {
                BaseEntry::Main { offset: 0 } => main[variable.index],
                BaseEntry::Public => public[variable.index],
                // Only the once-per-proof public send gate occurs here.
                BaseEntry::Preprocessed { offset: 0 } => Val::ONE,
                _ => panic!("unexpected lookup variable"),
            },
            SymbolicExpression::Add { x, y, .. } => {
                evaluate(x, main, public) + evaluate(y, main, public)
            }
            SymbolicExpression::Sub { x, y, .. } => {
                evaluate(x, main, public) - evaluate(y, main, public)
            }
            SymbolicExpression::Mul { x, y, .. } => {
                evaluate(x, main, public) * evaluate(y, main, public)
            }
            SymbolicExpression::Neg { x, .. } => -evaluate(x, main, public),
            _ => panic!("unexpected lookup expression"),
        }
    }

    fn single_row(value: u32) -> RowMajorMatrix<Val> {
        RowMajorMatrix::new(
            vec![Val::from_u32(value); NUM_ED25519_COLS],
            NUM_ED25519_COLS,
        )
    }

    // Inspect the actual registered lookup expressions, rather than a separate
    // model of the bounds. Every byte array and every public byte must have
    // exactly one raw and one scaled send; carry arrays must have only raw sends.
    #[test]
    fn registered_byte_ranges_reject_256_and_preserve_full_u16_carries() {
        let mut air = Ed25519Air::default();
        let lookups = <Ed25519Air as LookupAir<Val>>::get_lookups(&mut air);
        let mut trace = single_row(255);
        let columns: &mut Ed25519Cols<Val> = trace.values.as_mut_slice().borrow_mut();
        for carry_cells in [
            &mut columns.mul_a_carry,
            &mut columns.mul_b_carry,
            &mut columns.mul_c_carry,
            &mut columns.mul_xprime_carry,
            &mut columns.mul_yprime_carry,
            &mut columns.mul_zprime_carry,
            &mut columns.mul_tprime_carry,
        ] {
            carry_cells.fill(Val::from_u32(65535));
        }
        for carry_cells in [
            &mut columns.linear_y_minus_x_carry,
            &mut columns.linear_y_plus_x_carry,
            &mut columns.linear_d_carry,
            &mut columns.linear_e_carry,
            &mut columns.linear_f_carry,
            &mut columns.linear_g_carry,
            &mut columns.linear_h_carry,
        ] {
            carry_cells.fill(Val::from_u32(65535));
        }
        let public = vec![Val::from_u32(255); NUM_PUBLIC_VALUES];
        let expressions: Vec<_> = lookups
            .iter()
            .map(|lookup| &lookup.element_exprs[0][0])
            .collect();
        let values: Vec<_> = expressions
            .iter()
            .map(|expr| evaluate(expr, &trace.values, &public).as_canonical_u32())
            .collect();
        assert_eq!(
            values.len(),
            TOTAL_RANGE_CHECK_SENDS_PER_ROW + 2 * NUM_PUBLIC_VALUES
        );
        let byte_cells = 24 * NUM_LIMBS + NUM_PUBLIC_VALUES;
        let carry_cells = 7 * (NUM_MUL_CARRY_CELLS + NUM_LINEAR_CARRY_CELLS);
        assert_eq!(
            values.iter().filter(|&&value| value == 255).count(),
            byte_cells
        );
        assert_eq!(
            values.iter().filter(|&&value| value == 65280).count(),
            byte_cells
        );
        assert_eq!(
            values.iter().filter(|&&value| value == 65535).count(),
            carry_cells
        );
        assert!(values.iter().all(|&value| value <= 65535));

        // Under the previous raw-only relation, 256 was a valid table member.
        // With all candidate cells at 256, precisely each byte's scaled send
        // fails while the raw sends (including every carry) still fit.
        let tampered = single_row(256);
        let public = vec![Val::from_u32(256); NUM_PUBLIC_VALUES];
        let values: Vec<_> = expressions
            .iter()
            .map(|expr| evaluate(expr, &tampered.values, &public).as_canonical_u32())
            .collect();
        assert_eq!(
            values.iter().filter(|&&value| value == 256).count(),
            byte_cells + carry_cells
        );
        assert_eq!(
            values.iter().filter(|&&value| value > 65535).count(),
            byte_cells
        );
        assert!(256u64 * 65535 < Val::ORDER_U32 as u64);
    }

    #[test]
    fn extracted_events_match_registered_lookup_order_and_public_multiplicity() {
        let scalar = [255u8; 32];
        let mut trace = single_row(0);
        for (index, cell) in trace.values.iter_mut().enumerate() {
            *cell = Val::from_u32((index % 251) as u32);
        }
        let columns: &mut Ed25519Cols<Val> = trace.values.as_mut_slice().borrow_mut();
        columns.mul_a_carry.fill(Val::from_u32(65535));
        columns.linear_h_carry.fill(Val::from_u32(65535));
        let final_point = PointRepresentation::IDENTITY;
        let events = extract_all_range_check_send_events(&trace, &final_point, &scalar);
        let (x, y) = final_point.to_affine();
        let public: Vec<_> = x
            .limbs()
            .iter()
            .chain(y.limbs())
            .chain(scalar.iter())
            .map(|&byte| Val::from_u32(byte as u32))
            .collect();
        let mut air = Ed25519Air::default();
        let lookups = <Ed25519Air as LookupAir<Val>>::get_lookups(&mut air);
        let expected: Vec<_> = lookups
            .iter()
            .map(|lookup| {
                u16::try_from(
                    evaluate(&lookup.element_exprs[0][0], &trace.values, &public)
                        .as_canonical_u32(),
                )
                .unwrap()
            })
            .collect();
        assert_eq!(events, expected);
    }

    #[test]
    #[should_panic(expected = "range-check event is outside the u16 table")]
    fn byte_256_is_rejected_during_event_extraction() {
        extract_all_range_check_send_events(
            &single_row(256),
            &PointRepresentation::IDENTITY,
            &[0; 32],
        );
    }

    #[test]
    #[should_panic(expected = "range-check event is outside the u16 table")]
    fn carry_65536_is_rejected_without_truncation() {
        let mut trace = single_row(0);
        let columns: &mut Ed25519Cols<Val> = trace.values.as_mut_slice().borrow_mut();
        columns.mul_a_carry[0] = Val::from_u32(65536);
        extract_all_range_check_send_events(&trace, &PointRepresentation::IDENTITY, &[0; 32]);
    }

    #[test]
    #[should_panic(expected = "range-check event is outside the u16 table")]
    fn invalid_raw_field_value_is_not_truncated_to_u16() {
        extract_all_range_check_send_events(
            &single_row(65536),
            &PointRepresentation::IDENTITY,
            &[0; 32],
        );
    }
}

#[cfg(test)]
mod private_boundary_tests {
    use super::*;
    use crate::lookup_compat::{Kind, LookupAir};
    use crate::private_links::ED25519_SCALAR_BYTES_BUS;
    use p3_air::{BaseAir, BaseEntry, BaseLeaf, SymbolicExpression};

    fn eval(e: &SymbolicExpression<Val>, main: &[Val], prep: &[Val]) -> Val {
        match e {
            SymbolicExpression::Leaf(BaseLeaf::Constant(v)) => *v,
            SymbolicExpression::Leaf(BaseLeaf::Variable(v)) => match v.entry {
                BaseEntry::Main { offset: 0 } => main[v.index],
                BaseEntry::Preprocessed { offset: 0 } => prep[v.index],
                _ => panic!("private link must not read public values or next rows"),
            },
            SymbolicExpression::Add { x, y, .. } => eval(x, main, prep) + eval(y, main, prep),
            SymbolicExpression::Sub { x, y, .. } => eval(x, main, prep) - eval(y, main, prep),
            SymbolicExpression::Mul { x, y, .. } => eval(x, main, prep) * eval(y, main, prep),
            SymbolicExpression::Neg { x, .. } => -eval(x, main, prep),
            _ => panic!("unexpected scalar link expression"),
        }
    }

    #[test]
    fn private_mode_receives_32_unit_indexed_bytes_and_has_coordinate_only_ranges() {
        let mut scalar = [0u8; 32];
        for (i, b) in scalar.iter_mut().enumerate() {
            *b = (i * 7) as u8;
        }
        scalar[0] &= 248;
        scalar[31] = (scalar[31] & 127) | 64;
        let (trace, point) = generate_ed25519_trace::<Val>(&scalar);
        let private_events = extract_private_range_check_send_events(&trace, &point);
        let public_events = extract_all_range_check_send_events(&trace, &point, &scalar);
        assert_eq!(
            private_events.len(),
            trace.height() * TOTAL_RANGE_CHECK_SENDS_PER_ROW + 128
        );
        assert_eq!(public_events.len(), private_events.len() + 64);
        assert_eq!(&public_events[..private_events.len()], &private_events);
        let mut private = Ed25519Air::new_private();
        assert_eq!(
            <Ed25519Air as BaseAir<Val>>::num_public_values(&private),
            64
        );
        assert_eq!(
            <Ed25519Air as BaseAir<Val>>::num_public_values(&Ed25519Air::default()),
            96
        );
        let lookups = <Ed25519Air as LookupAir<Val>>::get_lookups(&mut private);
        assert_eq!(lookups.len(), TOTAL_RANGE_CHECK_SENDS_PER_ROW + 128 + 32);
        let links: Vec<_> = lookups
            .iter()
            .filter(|l| matches!(&l.kind,Kind::Global(name) if name == ED25519_SCALAR_BYTES_BUS))
            .collect();
        assert_eq!(links.len(), 32);
        let prep = <Ed25519Air as BaseAir<Val>>::preprocessed_trace(&private).unwrap();
        let mut received = vec![];
        for row in 0..256 {
            let main = &trace.values[row * trace.width..(row + 1) * trace.width];
            let fixed = &prep.values[row * prep.width..(row + 1) * prep.width];
            for link in &links {
                let count = eval(&link.multiplicities_exprs[0], main, fixed);
                if count != Val::ZERO {
                    assert_eq!(count, Val::ONE);
                    let index =
                        eval(&link.element_exprs[0][0], main, fixed).as_canonical_u32() as usize;
                    let byte =
                        eval(&link.element_exprs[0][1], main, fixed).as_canonical_u32() as u8;
                    assert_eq!(row, 8 * index + 7);
                    received.push((index, byte));
                }
            }
        }
        assert_eq!(
            received,
            scalar.iter().copied().enumerate().collect::<Vec<_>>()
        );
    }
}
