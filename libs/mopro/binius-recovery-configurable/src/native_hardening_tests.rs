//! Replay cardinality regressions; these do not run proofs.
use binius_field::Field;
use binius_spartan_frontend::{
    circuit_builder::{
        CircuitBuilder, ConstraintBuilder, InstanceGenerator, PublicAllocationKind as Kind,
        PublicFinalizationError as Error, WireAllocator,
    },
    constraint_system::{BlindingInfo, WireKind},
};
use binius_verifier::config::B128 as F;

#[test]
fn missing_inout_rejects_without_sealing_and_can_be_completed() {
    let mut builder = ConstraintBuilder::<F>::new();
    builder.alloc_inout();
    builder.alloc_inout();
    let (_, layout) = builder.build().finalize();
    assert!(layout.public_size() > layout.n_constants() + layout.n_inout());
    let mut generator = InstanceGenerator::new(&layout);
    let mut inout = WireAllocator::new(WireKind::InOut);
    generator.write_inout(inout.alloc(), F::ONE);
    let before = generator.public().to_vec();
    assert_eq!(
        generator.finalize_public(inout.len(), 0),
        Err(Error::CountMismatch {
            kind: Kind::Inout,
            expected: 2,
            actual: 1,
        })
    );
    assert!(!generator.public_evaluation_is_final());
    assert_eq!(generator.public(), before);
    generator.write_inout(inout.alloc(), F::ZERO);
    let frozen = generator.finalize_public(inout.len(), 0).unwrap();
    assert!(generator.public_evaluation_is_final());
    assert_eq!(frozen, generator.public());
    assert_eq!(
        generator.finalize_public(inout.len(), 0),
        Err(Error::AlreadyFinalized)
    );
}

#[test]
fn raw_precommit_count_excludes_padding_and_blinding() {
    let mut builder = ConstraintBuilder::<F>::new();
    for _ in 0..3 {
        builder.alloc_precommit();
    }
    let (_, layout) = builder.build().finalize();
    let layout = layout.with_blinding(BlindingInfo::default());
    assert_eq!(layout.n_precommit(), 3);
    assert!(layout.precommit_size() > layout.n_precommit());
    let mut generator = InstanceGenerator::new(&layout);
    let mut precommit = WireAllocator::new(WireKind::Precommit);
    generator.placeholder_precommit(precommit.alloc());
    let before = generator.public().to_vec();
    assert_eq!(
        generator.finalize_public(0, precommit.len()),
        Err(Error::CountMismatch {
            kind: Kind::Precommit,
            expected: 3,
            actual: 1,
        })
    );
    assert!(!generator.public_evaluation_is_final());
    assert_eq!(generator.public(), before);
    for _ in 0..2 {
        generator.placeholder_precommit(precommit.alloc());
    }
    assert_eq!(
        generator.finalize_public(0, precommit.len()).unwrap(),
        before
    );
}

#[test]
fn completeness_counts_dead_derived_intermediates() {
    let mut builder = ConstraintBuilder::<F>::new();
    let x = builder.alloc_inout();
    let dead = builder.mul(x, x);
    let alive = builder.add(dead, x);
    builder.assert_eq(alive, x);
    let (_, layout) = builder.build().finalize();
    assert_eq!(layout.n_derived_total(), 2);
    assert_eq!(layout.n_derived(), 1);
    let mut generator = InstanceGenerator::new(&layout);
    let mut inout = WireAllocator::new(WireKind::InOut);
    let wire = inout.alloc();
    assert_eq!(wire, x);
    let x = generator.write_inout(wire, F::ONE);
    let dead = generator.mul(x, x);
    let before = generator.public().to_vec();
    assert_eq!(
        generator.finalize_public(inout.len(), 0),
        Err(Error::CountMismatch {
            kind: Kind::Derived,
            expected: 2,
            actual: 1,
        })
    );
    assert!(!generator.public_evaluation_is_final());
    assert_eq!(generator.public(), before);
    generator.add(dead, x);
    generator.finalize_public(inout.len(), 0).unwrap();
}

#[test]
fn all_dead_derived_counts_are_retained_and_excess_replay_rejects() {
    let mut builder = ConstraintBuilder::<F>::new();
    let x = builder.alloc_inout();
    builder.mul(x, x); // No surviving constraint references this derived output.
    let (_, layout) = builder.build().finalize();
    assert_eq!(layout.n_derived_total(), 1);
    assert_eq!(layout.n_derived(), 0);
    for extra in [false, true] {
        let mut generator = InstanceGenerator::new(&layout);
        let mut inout = WireAllocator::new(WireKind::InOut);
        let x = generator.write_inout(inout.alloc(), F::ONE);
        generator.mul(x, x);
        if extra {
            generator.add(x, x);
            let before = generator.public().to_vec();
            assert_eq!(
                generator.finalize_public(inout.len(), 0),
                Err(Error::CountMismatch {
                    kind: Kind::Derived,
                    expected: 1,
                    actual: 2,
                })
            );
            assert!(!generator.public_evaluation_is_final());
            assert_eq!(generator.public(), before);
        } else {
            generator.finalize_public(inout.len(), 0).unwrap();
        }
    }
}
