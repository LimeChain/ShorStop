//! Compatibility for the adapter's existing symbolic lookup declarations.
//!
//! Batch AIR wrappers call `eval_lookups` after their ordinary constraint evaluation.
//! Leaf AIRs keep their existing `AirBuilder` bounds and standalone behavior.

use p3_air::SymbolicExpression;
use p3_field::Field;
use p3_lookup::{Count, InteractionBuilder};

pub use p3_lookup::Kind;

#[derive(Clone, Copy, Debug)]
pub enum Direction {
    Send,
    Receive,
}

impl Direction {
    /// Preserve the signed expressions exposed by the 0.5.2 declaration API.
    pub fn multiplicity<T: core::ops::Neg<Output = T>>(&self, mult: T) -> T {
        match self {
            Self::Send => -mult,
            Self::Receive => mult,
        }
    }
}

pub type LookupInput<F> = (Vec<SymbolicExpression<F>>, SymbolicExpression<F>, Direction);

#[derive(Clone, Debug)]
pub struct Lookup<F: Field> {
    pub kind: Kind,
    pub element_exprs: Vec<Vec<SymbolicExpression<F>>>,
    pub multiplicities_exprs: Vec<SymbolicExpression<F>>,
    pub columns: Vec<usize>,
    directions: Vec<Direction>,
}

pub trait LookupAir<F: Field> {
    fn add_lookup_columns(&mut self) -> Vec<usize> {
        Vec::new()
    }

    fn get_lookups(&mut self) -> Vec<Lookup<F>> {
        Vec::new()
    }

    fn register_lookup(&mut self, kind: Kind, inputs: &[LookupInput<F>]) -> Lookup<F> {
        let (element_exprs, multiplicities_exprs) = inputs
            .iter()
            .map(|(fields, mult, direction)| (fields.clone(), direction.multiplicity(mult.clone())))
            .unzip();
        Lookup {
            kind,
            element_exprs,
            multiplicities_exprs,
            columns: self.add_lookup_columns(),
            directions: inputs.iter().map(|(_, _, direction)| *direction).collect(),
        }
    }
}

/// Emit the adapter's legacy declarations into Plonky3's interaction builder.
///
/// Tuple order and bus names are retained.
/// The old API represented sends as negative counts; 0.8.0 uses positive sends.
/// All existing adapter sends are unit counts or constrained boolean selectors.
/// Receive counts supply the other side and can include the range table's variable multiplicity.
/// Multi-tuple global declarations are rejected rather than silently regrouped.
pub fn eval_lookups<AB, A>(air: &A, builder: &mut AB)
where
    AB: InteractionBuilder,
    AB::F: Field,
    A: LookupAir<AB::F> + Clone,
{
    let mut declaration = air.clone();
    for lookup in declaration.get_lookups() {
        assert_eq!(
            lookup.element_exprs.len(),
            lookup.multiplicities_exprs.len()
        );
        assert_eq!(lookup.element_exprs.len(), lookup.directions.len());
        let tuples = lookup
            .element_exprs
            .iter()
            .zip(&lookup.multiplicities_exprs)
            .zip(&lookup.directions)
            .map(|((fields, old_count), direction)| {
                let fields = fields.iter().map(|field| field.resolve(builder)).collect();
                let count = -old_count.resolve(builder);
                let count = match direction {
                    Direction::Send => Count::bounded(count, 1),
                    Direction::Receive => Count::provided(count),
                };
                (fields, count)
            })
            .collect::<Vec<_>>();
        match lookup.kind {
            Kind::Global(name) => {
                assert_eq!(
                    tuples.len(),
                    1,
                    "legacy global lookup must contain one tuple"
                );
                for (fields, count) in tuples {
                    builder.push_interaction(&name, fields, count);
                }
            }
            Kind::Local => builder.push_local_interaction(tuples),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_air::symbolic::AirLayout;
    use p3_air::BaseLeaf;
    use p3_baby_bear::BabyBear;
    use p3_field::PrimeCharacteristicRing;
    use p3_lookup::InteractionSymbolicBuilder;

    type F = BabyBear;

    #[derive(Clone)]
    struct Declarations;

    impl LookupAir<F> for Declarations {
        fn get_lookups(&mut self) -> Vec<Lookup<F>> {
            [Direction::Send, Direction::Receive]
                .into_iter()
                .enumerate()
                .map(|(index, direction)| {
                    self.register_lookup(
                        Kind::Global(format!("bus-{index}")),
                        &[(
                            vec![F::from_u32(2).into(), F::from_u32(3).into()],
                            F::ONE.into(),
                            direction,
                        )],
                    )
                })
                .collect()
        }
    }

    fn constant_value(expr: &SymbolicExpression<F>) -> F {
        match expr {
            SymbolicExpression::Leaf(BaseLeaf::Constant(value)) => *value,
            SymbolicExpression::Add { x, y, .. } => constant_value(x) + constant_value(y),
            SymbolicExpression::Sub { x, y, .. } => constant_value(x) - constant_value(y),
            SymbolicExpression::Mul { x, y, .. } => constant_value(x) * constant_value(y),
            SymbolicExpression::Neg { x, .. } => -constant_value(x),
            _ => panic!("expected an expression containing only constants"),
        }
    }

    #[test]
    fn preserves_legacy_signs_and_emits_ordered_interactions() {
        let legacy = Declarations.get_lookups();
        assert_eq!(
            constant_value(&legacy[0].multiplicities_exprs[0]),
            F::NEG_ONE
        );
        assert_eq!(constant_value(&legacy[1].multiplicities_exprs[0]), F::ONE);

        let mut builder = InteractionSymbolicBuilder::<F, F>::new(AirLayout::default());
        eval_lookups(&Declarations, &mut builder);
        let interactions = builder.global_interactions();
        assert_eq!(interactions.len(), 2);
        for (index, interaction) in interactions.iter().enumerate() {
            assert_eq!(interaction.bus_name, format!("bus-{index}"));
            assert_eq!(constant_value(&interaction.fields[0]), F::from_u32(2));
            assert_eq!(constant_value(&interaction.fields[1]), F::from_u32(3));
        }
        assert_eq!(constant_value(&interactions[0].count), F::ONE);
        assert_eq!(constant_value(&interactions[1].count), F::NEG_ONE);
        assert_eq!(interactions[0].count_weight, 1);
        assert_eq!(interactions[1].count_weight, 0);
    }
}
