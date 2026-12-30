use crate::backend::halo2_proofs::{
    circuit::{AssignedCell, Layouter},
    plonk::{Advice, Column, ConstraintSystem, Constraints, Error, Expression, Selector},
    poly::Rotation,
};
use crate::backend::pasta_curves::group::ff::Field;
use crate::backend::pasta_curves::pallas;

#[derive(Clone, Copy, Debug)]
pub(super) struct NonZeroConfig {
    value: Column<Advice>,
    inverse: Column<Advice>,
    q_value_nonzero: Selector,
}

impl NonZeroConfig {
    pub(super) fn configure(
        meta: &mut ConstraintSystem<pallas::Base>,
        advices: [Column<Advice>; 2],
    ) -> Self {
        let q_value_nonzero = meta.selector();

        meta.create_gate("field element != 0", |meta| {
            let q = meta.query_selector(q_value_nonzero);
            let value = meta.query_advice(advices[0], Rotation::cur());
            let inv = meta.query_advice(advices[1], Rotation::cur());
            let one = Expression::Constant(pallas::Base::one());
            Constraints::with_selector(q, [("value * inv = 1", value * inv - one)])
        });

        Self {
            value: advices[0],
            inverse: advices[1],
            q_value_nonzero,
        }
    }

    pub(super) fn constrain_nonzero(
        &self,
        mut layouter: impl Layouter<pallas::Base>,
        label: &'static str,
        cell: &AssignedCell<pallas::Base, pallas::Base>,
    ) -> Result<(), Error> {
        layouter.assign_region(
            || label,
            |mut region| {
                self.q_value_nonzero.enable(&mut region, 0)?;

                let value = cell.value().copied();
                let value_copy = region.assign_advice(|| "value", self.value, 0, || value)?;
                region.constrain_equal(value_copy.cell(), cell.cell())?;

                region.assign_advice(
                    || "value_inv",
                    self.inverse,
                    0,
                    || value.map(|value| value.invert().unwrap_or(pallas::Base::zero())),
                )?;

                Ok(())
            },
        )
    }
}
