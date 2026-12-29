use crate::backend::halo2_gadgets::utilities::cond_swap::{CondSwapChip, CondSwapInstructions};
use crate::backend::halo2_proofs::{
    circuit::{Layouter, Value},
    plonk,
};
use crate::backend::pasta_curves::pallas;

use super::poseidon_hash;
use crate::{
    hashes::voter_entry_inputs,
    name_vote::{
        shared_values::{coordinate_cells, FieldCell, SharedValues},
        NameVoteConfig, VOTER_TREE_DEPTH,
    },
};

pub(in crate::name_vote) fn calculate_voter_entry(
    config: &NameVoteConfig,
    layouter: impl Layouter<pallas::Base>,
    shared: &SharedValues,
) -> Result<FieldCell, plonk::Error> {
    let inputs = voter_entry_inputs(
        shared.voter_entry_label.clone(),
        shared.entry_number.clone(),
        coordinate_cells(&shared.diversified_base),
        coordinate_cells(&shared.transmission_key),
    );
    poseidon_hash(config, layouter, inputs)
}

pub(in crate::name_vote) fn calculate_voter_list_root(
    config: &NameVoteConfig,
    mut layouter: impl Layouter<pallas::Base>,
    voter_entry: FieldCell,
    is_right_child: [Value<bool>; VOTER_TREE_DEPTH],
    siblings: [Value<pallas::Base>; VOTER_TREE_DEPTH],
) -> Result<FieldCell, plonk::Error> {
    let swap_chip = CondSwapChip::construct(config.swap.clone());
    let mut running_hash = voter_entry;
    for level in 0..VOTER_TREE_DEPTH {
        let (left, right) = swap_chip.swap(
            layouter.namespace(|| format!("order level {level}")),
            (running_hash, siblings[level]),
            is_right_child[level],
        )?;
        running_hash = poseidon_hash(
            config,
            layouter.namespace(|| format!("hash level {level}")),
            [left, right],
        )?;
    }
    Ok(running_hash)
}
