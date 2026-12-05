use super::*;
use crate::Val;
use p3_air::check_constraints;
use p3_field::PrimeField32;
use p3_matrix::Matrix;
use sha2::{Digest, Sha512};
pub(crate) fn digest(trace: &RowMajorMatrix<Val>) -> [u8; 64] {
    let l: &Cols<Val> = trace.values[80 * WIDTH..81 * WIDTH].borrow();
    core::array::from_fn(|byte| {
        (0..8).fold(0, |acc, bit| {
            acc | ((l.digest[byte / 8][8 * (7 - byte % 8) + bit].as_canonical_u32() as u8) << bit)
        })
    })
}
#[test]
fn compact_sha_matches_independent_sha512_vectors_and_layout() {
    for seed in [[0; 32], [255; 32], core::array::from_fn(|i| i as u8)] {
        let trace = generate_trace::<Val>(&seed);
        assert_eq!(trace.height(), 256);
        assert_eq!(trace.width(), 2552);
        assert_eq!(digest(&trace).as_slice(), Sha512::digest(seed).as_slice());
        check_constraints(&CompactSeedShaAir, &trace, &[]);
    }
    assert_eq!(
        <CompactSeedShaAir as BaseAir<Val>>::main_next_row_columns(&CompactSeedShaAir),
        (0..1792).collect::<Vec<_>>()
    );
    let mut air = CompactSeedShaAir;
    let lookups = <CompactSeedShaAir as LookupAir<Val>>::get_lookups(&mut air);
    assert_eq!(lookups.len(), 1);
    assert_eq!(lookups[0].element_exprs[0].len(), 128);
}
#[test]
fn regenerated_schedule_state_and_digest_faults_are_rejected() {
    for fault in 0..3 {
        let trace = generate_faulty_trace::<Val>(&[9; 32], fault);
        assert_ne!(
            digest(&trace).as_slice(),
            Sha512::digest([9; 32]).as_slice()
        );
        assert!(
            std::panic::catch_unwind(|| check_constraints(&CompactSeedShaAir, &trace, &[]))
                .is_err(),
            "fault {fault}"
        );
    }
}
#[test]
fn initial_padding_seed_carry_and_boolean_corruption_are_rejected() {
    for mutation in 0..5 {
        let mut trace = generate_trace::<Val>(&[9; 32]);
        let row = if mutation == 2 { 18 } else { 0 };
        let l: &mut Cols<Val> = trace.values[row * WIDTH..(row + 1) * WIDTH].borrow_mut();
        match mutation {
            0 => l.schedule[4][63] = Val::ZERO,
            1 => l.state[0][0] += Val::ONE,
            2 => l.seed[0][0] = Val::ONE - l.seed[0][0],
            3 => l.round_carries[0][0] = Val::from_u32(3),
            _ => l.tmp1[0] = Val::from_u32(2),
        }
        assert!(
            std::panic::catch_unwind(|| check_constraints(&CompactSeedShaAir, &trace, &[]))
                .is_err(),
            "mutation {mutation}"
        );
    }
}
