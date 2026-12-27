use crate::backend::composition::OrchardFixedBasesFull;
use crate::backend::halo2_gadgets::ecc::{FixedPoint, ScalarFixed};
use crate::backend::halo2_proofs::{
    circuit::{Layouter, Value},
    plonk,
};
use crate::backend::pasta_curves::pallas;

use crate::name_vote::{
    shared_values::{FieldCell, SharedValues},
    NameVoteConfig,
};

pub(in crate::name_vote) fn calculate_randomized_key(
    config: &NameVoteConfig,
    mut layouter: impl Layouter<pallas::Base>,
    shared: &SharedValues,
    randomizer: Value<pallas::Scalar>,
) -> Result<[FieldCell; 2], plonk::Error> {
    let randomizer = ScalarFixed::new(
        config.ecc_chip(),
        layouter.namespace(|| "alpha"),
        randomizer,
    )?;
    let spend_auth_base =
        FixedPoint::from_inner(config.ecc_chip(), OrchardFixedBasesFull::SpendAuthG);
    let (mask, _) = spend_auth_base.mul(layouter.namespace(|| "[alpha] G"), randomizer)?;
    let randomized_key = mask.add(
        layouter.namespace(|| "ak + [alpha] G"),
        &shared.spend_validating_key,
    )?;
    Ok([randomized_key.inner().x(), randomized_key.inner().y()])
}
