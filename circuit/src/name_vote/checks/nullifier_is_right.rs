use crate::backend::halo2_proofs::{circuit::Layouter, plonk};
use crate::backend::pasta_curves::pallas;

use super::poseidon_hash;
use crate::{
    hashes::nullifier_inputs,
    name_vote::{
        shared_values::{FieldCell, SharedValues},
        NameVoteConfig,
    },
};

pub(in crate::name_vote) fn calculate_nullifier(
    config: &NameVoteConfig,
    layouter: impl Layouter<pallas::Base>,
    shared: &SharedValues,
) -> Result<FieldCell, plonk::Error> {
    let inputs = nullifier_inputs(
        shared.nullifier_label.clone(),
        shared.nullifier_deriving_key.clone(),
        shared.public_poll_id.clone(),
        shared.entry_number.clone(),
    );
    poseidon_hash(config, layouter, inputs)
}
