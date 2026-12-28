// Copyright 2026 The Binius Developers

//! Generic field element over a pluggable [`CircuitBuilder`] backend.
//!
//! [`CircuitElem<F, B>`] is a field element that is either a known `Constant` or a `Wire` in a
//! [`CircuitBuilder`] `B`. The arithmetic-trait impls on [`CircuitElem`] are written once and
//! reused across all backends; each operation either folds constants at the `F` level or delegates
//! to the builder's `add`/`mul`/`hint`/… on the wire type `B::Wire`. The backends are the frontend
//! builders themselves:
//!
//! - [`ConstraintBuilder`] — symbolic constraint recording (used by
//!   [`IronSpartanBuilderChannel`](super::builder_channel::IronSpartanBuilderChannel)).
//! - [`InstanceGenerator`] — reconstructs the public-input vector during verification (used by
//!   [`ZKWrappedVerifierChannel`](super::zk_wrapped_channel::ZKWrappedVerifierChannel)).
//! - [`WitnessGenerator`] — concrete evaluation that fills a witness (used by
//!   `binius_spartan_prover::wrapper::ReplayChannel`).
//!
//! [`CircuitBuilder`]: binius_spartan_frontend::circuit_builder::CircuitBuilder
//! [`ConstraintBuilder`]: binius_spartan_frontend::circuit_builder::ConstraintBuilder
//! [`InstanceGenerator`]: binius_spartan_frontend::circuit_builder::InstanceGenerator
//! [`WitnessGenerator`]: binius_spartan_frontend::circuit_builder::WitnessGenerator

use std::{
	cell::RefCell,
	fmt,
	iter::{Product, Sum},
	ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
	rc::{Rc, Weak},
};

use binius_field::{
	ExtensionField, Field,
	arithmetic_traits::{InvertOrZero, Square},
	field::FieldOps,
};
use binius_spartan_frontend::circuit_builder::CircuitBuilder;

use super::gadgets;

/// A field element that is either a known constant or a wire in a [`CircuitBuilder`] `B`.
///
/// The `Wire` variant holds a [`Weak`] reference to the shared builder; it must outlive any
/// operation performed on the element. Arithmetic over all-`Constant` operands folds at the `F`
/// level without touching a builder; any `Wire` operand routes the operation through `B`.
pub enum CircuitElem<F: Field, B: CircuitBuilder<Field = F>> {
	Constant(F),
	Wire {
		builder: Weak<RefCell<B>>,
		wire: B::Wire,
	},
}

// Manual `Debug`: the derived impl would bound the type parameter `B: Debug`, but the field is the
// associated type `B::Wire`, so we bound that instead.
impl<F: Field, B: CircuitBuilder<Field = F>> fmt::Debug for CircuitElem<F, B>
where
	B::Wire: fmt::Debug,
{
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Constant(c) => f.debug_tuple("Constant").field(c).finish(),
			Self::Wire { wire, .. } => f.debug_struct("Wire").field("wire", wire).finish(),
		}
	}
}

// Manual `Clone` that does not require `B: Clone` (the derived impl would, even though
// `Weak<T>: Clone` for any `T` and `B::Wire: Copy`).
impl<F: Field, B: CircuitBuilder<Field = F>> Clone for CircuitElem<F, B> {
	fn clone(&self) -> Self {
		match self {
			Self::Constant(c) => Self::Constant(*c),
			Self::Wire { builder, wire } => Self::Wire {
				builder: builder.clone(),
				wire: *wire,
			},
		}
	}
}

impl<F, B> CircuitElem<F, B>
where
	F: Field,
	B: CircuitBuilder<Field = F>,
{
	/// Construct a [`Self::Wire`] anchored to a shared builder via a [`Weak`] reference.
	pub fn wire(builder: &Rc<RefCell<B>>, wire: B::Wire) -> Self {
		Self::Wire {
			builder: Rc::downgrade(builder),
			wire,
		}
	}

	/// Lowers this element to a wire on `builder`, materializing a `Constant` via
	/// [`CircuitBuilder::constant`]. A `Wire`'s backing builder is assumed to be `builder`; callers
	/// mixing elements from different channels must check that themselves (as [`Self::combine`]
	/// does).
	pub fn to_wire(&self, builder: &mut B) -> B::Wire {
		match self {
			Self::Constant(val) => builder.constant(*val),
			Self::Wire { wire, .. } => *wire,
		}
	}

	/// Combine `elems` under an operation. If every input is a `Constant`, fold at the `F` level
	/// via `f_op` (no builder is touched). Otherwise convert constants to wires on the shared
	/// builder and run `builder_op` over the wires.
	// The two arms are long and the wire arm is the one the doc comment leads with, so
	// `map_or_else` would put them in the wrong order.
	#[allow(clippy::option_if_let_else)]
	pub fn combine<const IN: usize, const OUT: usize>(
		elems: [&Self; IN],
		f_op: impl Fn([F; IN]) -> [F; OUT],
		builder_op: impl Fn(&mut B, [B::Wire; IN]) -> [B::Wire; OUT],
	) -> [Self; OUT] {
		let builder = elems.iter().find_map(|elem| match elem {
			Self::Wire { builder, .. } => Some(builder),
			_ => None,
		});

		if let Some(builder_ptr) = builder {
			let Some(builder) = builder_ptr.upgrade() else {
				panic!("combine cannot be called on a CircuitElem after the channel is closed");
			};
			let mut builder = builder.borrow_mut();

            if builder.public_evaluation_is_final() {
                // Preserve ownership checks even when no derived wire is allocated.
                for elem in elems {
                    if let Self::Wire { builder: other, .. } = elem {
                        assert!(
                            Weak::ptr_eq(builder_ptr, other),
                            "all combined CircuitElems must come from the same channel"
                        );
                    }
                }
                let values = elems.map(|elem| match elem {
                    Self::Constant(value) => Some(*value),
                    Self::Wire { wire, .. } => builder.final_public_value(*wire),
                });
                if values.iter().all(Option::is_some) {
                    return f_op(values.map(Option::unwrap)).map(Self::Constant);
                }
            }
			let inner_wires = elems.map(|elem| match elem {
				Self::Constant(val) => builder.constant(*val),
				Self::Wire {
					builder: other_builder_ptr,
					wire,
				} => {
					assert!(
						Weak::ptr_eq(builder_ptr, other_builder_ptr),
						"all combined CircuitElems must come from the same channel"
					);
					*wire
				}
			});
			builder_op(&mut builder, inner_wires).map(|wire| Self::Wire {
				builder: builder_ptr.clone(),
				wire,
			})
		} else {
			let inner_constants = elems.map(|elem| {
				let Self::Constant(val) = elem else {
					unreachable!(
						"the enum has only two variants; none of them are Wire; thus all must be Constant"
					);
				};
				*val
			});
			f_op(inner_constants).map(Self::Constant)
		}
	}

	/// Variable-arity sibling of [`Self::combine`].
	///
	/// `f_op` and `builder_op` must return a `Vec` of length `n_out`; checked via
	/// `debug_assert_eq!`.
	#[allow(clippy::option_if_let_else)]
	pub fn combine_varlen(
		elems: &[&Self],
		n_out: usize,
		f_op: impl FnOnce(&[F]) -> Vec<F>,
		builder_op: impl FnOnce(&mut B, &[B::Wire]) -> Vec<B::Wire>,
	) -> Vec<Self> {
		let builder = elems.iter().find_map(|elem| match elem {
			Self::Wire { builder, .. } => Some(builder),
			_ => None,
		});

		if let Some(builder_ptr) = builder {
			let Some(builder) = builder_ptr.upgrade() else {
				panic!(
					"combine_varlen cannot be called on a CircuitElem after the channel is closed"
				);
			};
			let mut builder = builder.borrow_mut();

            if builder.public_evaluation_is_final() {
                for elem in elems {
                    if let Self::Wire { builder: other, .. } = elem {
                        assert!(
                            Weak::ptr_eq(builder_ptr, other),
                            "all combined CircuitElems must come from the same channel"
                        );
                    }
                }
                let values: Option<Vec<F>> = elems
                    .iter()
                    .map(|elem| match elem {
                    Self::Constant(value) => Some(*value),
                    Self::Wire { wire, .. } => builder.final_public_value(*wire),
                    })
                    .collect();
                if let Some(values) = values {
                    let result = f_op(&values);
                    assert_eq!(result.len(), n_out);
                    return result.into_iter().map(Self::Constant).collect();
                }
            }
			let inner_wires = elems
				.iter()
				.map(|elem| match elem {
					Self::Constant(val) => builder.constant(*val),
					Self::Wire {
						builder: other_builder_ptr,
						wire,
					} => {
						assert!(
							Weak::ptr_eq(builder_ptr, other_builder_ptr),
							"all combined CircuitElems must come from the same channel"
						);
						*wire
					}
				})
				.collect::<Vec<_>>();
			let result = builder_op(&mut builder, &inner_wires);
			debug_assert_eq!(result.len(), n_out);
			result
				.into_iter()
				.map(|wire| Self::Wire {
					builder: builder_ptr.clone(),
					wire,
				})
				.collect()
		} else {
			let inner_constants = elems
				.iter()
				.map(|elem| {
					let Self::Constant(val) = elem else {
						unreachable!(
							"no Wire variant exists in elems; all entries must be Constant"
						);
					};
					*val
				})
				.collect::<Vec<_>>();
			let result = f_op(&inner_constants);
			debug_assert_eq!(result.len(), n_out);
			result.into_iter().map(Self::Constant).collect()
		}
	}
}

// In characteristic 2, negation is identity.
// TODO: For the sake of purity, it would be nice for CircuitBuilder to have a neg method
impl<F: Field, B: CircuitBuilder<Field = F>> Neg for CircuitElem<F, B> {
	type Output = Self;

	fn neg(self) -> Self {
		self
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> Add for CircuitElem<F, B> {
	type Output = Self;

	fn add(self, rhs: Self) -> Self {
		self + &rhs
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> Sub for CircuitElem<F, B> {
	type Output = Self;

	fn sub(self, rhs: Self) -> Self {
		self - &rhs
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> Mul for CircuitElem<F, B> {
	type Output = Self;

	fn mul(self, rhs: Self) -> Self {
		self * &rhs
	}
}

// By-reference variants: clone and delegate.

impl<F, B> Add<&Self> for CircuitElem<F, B>
where
	F: Field,
	B: CircuitBuilder<Field = F>,
{
	type Output = Self;

	fn add(self, rhs: &Self) -> Self {
		&self + rhs
	}
}

impl<F, B> Sub<&Self> for CircuitElem<F, B>
where
	F: Field,
	B: CircuitBuilder<Field = F>,
{
	type Output = Self;

	fn sub(self, rhs: &Self) -> Self {
		&self - rhs
	}
}

impl<F, B> Mul<&Self> for CircuitElem<F, B>
where
	F: Field,
	B: CircuitBuilder<Field = F>,
{
	type Output = Self;

	fn mul(self, rhs: &Self) -> Self {
		&self * rhs
	}
}

impl<F, B> Add for &CircuitElem<F, B>
where
	F: Field,
	B: CircuitBuilder<Field = F>,
{
	type Output = CircuitElem<F, B>;

	fn add(self, rhs: Self) -> Self::Output {
		let [ret] = CircuitElem::combine(
			[self, rhs],
			|[lhs, rhs]| [lhs + rhs],
			|builder, [lhs, rhs]| [builder.add(lhs, rhs)],
		);
		ret
	}
}

impl<F, B> Sub for &CircuitElem<F, B>
where
	F: Field,
	B: CircuitBuilder<Field = F>,
{
	type Output = CircuitElem<F, B>;

	fn sub(self, rhs: Self) -> Self::Output {
		let [ret] = CircuitElem::combine(
			[self, rhs],
			|[lhs, rhs]| [lhs - rhs],
			|builder, [lhs, rhs]| [builder.sub(lhs, rhs)],
		);
		ret
	}
}

impl<F, B> Mul for &CircuitElem<F, B>
where
	F: Field,
	B: CircuitBuilder<Field = F>,
{
	type Output = CircuitElem<F, B>;

	fn mul(self, rhs: Self) -> Self::Output {
		// Short-circuit `wire * 0 = 0` so the wrapper does not allocate a multiplication
		// constraint that pins a wire to zero.
		if matches!(self, CircuitElem::Constant(c) if *c == F::ZERO)
			|| matches!(rhs, CircuitElem::Constant(c) if *c == F::ZERO)
		{
			return CircuitElem::Constant(F::ZERO);
		}
		let [ret] = CircuitElem::combine(
			[self, rhs],
			|[lhs, rhs]| [lhs * rhs],
			|builder, [lhs, rhs]| [builder.mul(lhs, rhs)],
		);
		ret
	}
}

// Assign variants.

impl<F: Field, B: CircuitBuilder<Field = F>> AddAssign for CircuitElem<F, B> {
	fn add_assign(&mut self, rhs: Self) {
		*self = &*self + &rhs;
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> SubAssign for CircuitElem<F, B> {
	fn sub_assign(&mut self, rhs: Self) {
		*self = &*self - &rhs;
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> MulAssign for CircuitElem<F, B> {
	fn mul_assign(&mut self, rhs: Self) {
		*self = &*self * &rhs;
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> AddAssign<&Self> for CircuitElem<F, B> {
	fn add_assign(&mut self, rhs: &Self) {
		*self = &*self + rhs;
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> SubAssign<&Self> for CircuitElem<F, B> {
	fn sub_assign(&mut self, rhs: &Self) {
		*self = &*self - rhs;
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> MulAssign<&Self> for CircuitElem<F, B> {
	fn mul_assign(&mut self, rhs: &Self) {
		*self = &*self * rhs;
	}
}

// Sum and Product

impl<F: Field, B: CircuitBuilder<Field = F>> Sum for CircuitElem<F, B> {
	fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
		iter.fold(CircuitElem::Constant(F::ZERO), |acc, x| acc + x)
	}
}

impl<'a, F: Field, B: CircuitBuilder<Field = F>> Sum<&'a Self> for CircuitElem<F, B> {
	fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
		iter.fold(Self::Constant(F::ZERO), |acc, x| acc + x)
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> Product for CircuitElem<F, B> {
	fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
		iter.fold(Self::Constant(F::ONE), |acc, x| acc * x)
	}
}

impl<'a, F: Field, B: CircuitBuilder<Field = F>> Product<&'a Self> for CircuitElem<F, B> {
	fn product<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
		iter.fold(Self::Constant(F::ONE), |acc, x| acc * x)
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> Square for CircuitElem<F, B> {
	fn square(self) -> Self {
        let [ret] = Self::combine(
            [&self],
            |[x]| [x.square()],
            |builder, [x]| [builder.mul(x, x)],
        );
        ret
    }
}

impl<F: Field, B: CircuitBuilder<Field = F>> CircuitElem<F, B> {
    // Safe internal lowering, not a general constrained zero-admitting inverse API.
    // The builder path retains x * inverse == 1, so a symbolic zero is unsatisfiable.
    fn inverse_for_lowering(self) -> Self {
        let [ret] = Self::combine(
            [&self],
            // Total native evaluation matches the hint path, including zero.
            |[x]| [x.invert_or_zero()],
            |builder, [x]| {
                let [inv] = builder.hint([x], |[v]| [v.invert_or_zero()]);
                let one = builder.constant(F::ONE);
                let product = builder.mul(x, inv);
                builder.assert_eq(product, one);
                [inv]
            },
        );
		ret
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> InvertOrZero for CircuitElem<F, B> {
	/// Not implemented: nothing the wrapper runs inverts a value that may be zero.
	///
	/// The verifier's own inversions are all of random challenges, which it argues are non-zero,
	/// so they go through [`InvertOrZero::invert`] below. Constraining the zero case as well would
	/// cost extra constraints on every one of them, to admit an input no caller has.
	///
	/// This panics while the circuit is being built rather than at proving time, so a caller that
	/// does need it fails loudly and can implement it then.
	fn invert_or_zero(self) -> Self {
		unimplemented!(
			"the wrapper inverts only values argued non-zero; use `invert` (see its safety \
			 contract), or implement this if a zero-admitting inverse is ever needed"
		)
	}

	/// Constrains the hinted inverse with the single product the contract allows.
	///
	/// # Safety
	///
	/// The caller guarantees the value is non-zero. At zero the emitted constraint `x * inv == 1`
	/// is unsatisfiable, so the circuit becomes unprovable rather than yielding a wrong proof.
	unsafe fn invert(self) -> Self {
        self.inverse_for_lowering()
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> FieldOps for CircuitElem<F, B> {
	type Scalar = F;

	fn zero() -> Self {
		Self::Constant(F::ZERO)
	}

	fn one() -> Self {
		Self::Constant(F::ONE)
	}

	fn square_transpose<FSub: Field>(elems: &mut [Self])
	where
		Self::Scalar: ExtensionField<FSub>,
	{
		let degree = F::DEGREE;
		assert_eq!(elems.len(), degree);

		if degree == 1 {
			return;
		}

		let inputs = elems.iter().collect::<Vec<_>>();
		let outputs = Self::combine_varlen(
			&inputs,
			degree,
			|vals| {
				let mut out = vals.to_vec();
				<F as ExtensionField<FSub>>::square_transpose(&mut out);
				out
			},
			|builder, wires| gadgets::square_transpose::<_, FSub>(builder, wires),
		);
		for (e, out) in elems.iter_mut().zip(outputs) {
			*e = out;
		}
	}
}

impl<F: Field, B: CircuitBuilder<Field = F>> From<F> for CircuitElem<F, B> {
	fn from(val: F) -> Self {
		Self::Constant(val)
	}
}

#[cfg(test)]
mod native_inverse_tests {
    use super::*;
    use binius_field::Ghash128b as F;
    use binius_spartan_frontend::{
        circuit_builder::{ConstraintBuilder, InstanceGenerator, WireAllocator},
        constraint_system::WireKind,
    };
    use std::sync::Arc;
    type Elem = CircuitElem<F, InstanceGenerator<F>>;

    fn sealed_public(value: F) -> (Rc<RefCell<InstanceGenerator<F>>>, Elem, Vec<F>) {
        let mut builder = ConstraintBuilder::<F>::new();
        let x = builder.alloc_inout();
        let constant = builder.constant(value);
        builder.assert_eq(x, constant);
        let (_, layout) = builder.build().finalize();
        assert_eq!(layout.n_derived_total(), 0);
        let generator = Rc::new(RefCell::new(InstanceGenerator::new(Arc::new(layout))));
        let mut inout = WireAllocator::new(WireKind::InOut);
        let wire = inout.alloc();
        assert_eq!(wire, x);
        let public = generator.borrow_mut().write_inout(wire, value);
        let elem = Elem::wire(&generator, public);
        let frozen = generator
            .borrow_mut()
            .finalize_public(inout.len(), 0)
            .unwrap();
        (generator, elem, frozen)
    }

    #[test]
    fn zero_public_wire_uses_total_native_lowering_after_finalization() {
        let (generator, zero, frozen) = sealed_public(F::ZERO);
        assert!(matches!(zero, Elem::Wire { .. }));
        // This safe helper probes the zero case without violating unsafe invert's contract.
        // It is a lowering regression, not a proof of a zero multiplicative inverse.
        let result = zero.inverse_for_lowering();
        assert!(matches!(result, Elem::Constant(v) if v == F::ZERO.invert_or_zero()));
        assert_eq!(generator.borrow().public(), frozen.as_slice());
    }

    #[test]
    fn nonzero_public_inverse_folds_without_mutating_frozen_data() {
        let value = F::MULTIPLICATIVE_GENERATOR;
        let (generator, elem, frozen) = sealed_public(value);
        // SAFETY: the field's multiplicative generator is nonzero.
        let result = unsafe { elem.invert() };
        assert!(matches!(result, Elem::Constant(v) if value * v == F::ONE));
        assert_eq!(generator.borrow().public(), frozen.as_slice());
    }

    #[test]
    fn inverse_before_finalization_retains_hint_and_product_replay() {
        let builder = Rc::new(RefCell::new(ConstraintBuilder::<F>::new()));
        let x = builder.borrow_mut().alloc_inout();
        let symbolic = CircuitElem::wire(&builder, x);
        // The helper builds the same nonzero-inverse hint/product constraint schedule.
        let _inverse = symbolic.inverse_for_lowering();
        let (_, layout) = Rc::try_unwrap(builder)
            .unwrap()
            .into_inner()
            .build()
            .finalize();
        assert_eq!(layout.n_derived_total(), 2);
        assert_eq!(layout.n_derived(), 1);
        let product_index = layout.n_constants() + layout.n_inout();
        let generator = Rc::new(RefCell::new(InstanceGenerator::new(Arc::new(layout))));
        let value = F::MULTIPLICATIVE_GENERATOR;
        let mut inout = WireAllocator::new(WireKind::InOut);
        let public = generator.borrow_mut().write_inout(inout.alloc(), value);
        // SAFETY: value is the nonzero multiplicative generator.
        let inverse = unsafe { Elem::wire(&generator, public).invert() };
        assert!(
            matches!(inverse, Elem::Wire { wire, .. } if wire.value() == Some(value.invert_or_zero()))
        );
        let frozen = generator
            .borrow_mut()
            .finalize_public(inout.len(), 0)
            .unwrap();
        assert_eq!(frozen[product_index], F::ONE);
    }
}
