use crate::backend::composition::AddInstruction;
use crate::backend::halo2_gadgets::utilities::lookup_range_check::LookupRangeCheck;
use crate::backend::halo2_proofs::{circuit::Layouter, plonk};
use crate::backend::pasta_curves::pallas;

use crate::name_vote::{shared_values::SharedValues, NameVoteConfig};

pub(in crate::name_vote) fn check_at_most_one_bit(
    config: &NameVoteConfig,
    mut layouter: impl Layouter<pallas::Base>,
    shared: &SharedValues,
) -> Result<(), plonk::Error> {
    let [first, rest @ ..] = &shared.bits;
    let mut sum = first.clone();
    for (step, bit) in rest.iter().enumerate() {
        sum = config.add_chip().add(
            layouter.namespace(|| format!("add bit {}", step + 1)),
            &sum,
            bit,
        )?;
    }
    config
        .range_check
        .copy_short_check(layouter.namespace(|| "the sum is 0 or 1"), sum, 1)
}
