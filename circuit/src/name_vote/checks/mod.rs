mod address_is_mine;
mod at_most_one_bit;
mod bits_are_encrypted;
mod entry_is_listed;
mod nullifier_is_right;
mod signing_key_is_mine;

pub(super) use address_is_mine::check_address_is_mine;
pub(super) use at_most_one_bit::check_at_most_one_bit;
pub(super) use bits_are_encrypted::calculate_ciphertexts;
pub(super) use entry_is_listed::{calculate_voter_entry, calculate_voter_list_root};
pub(super) use nullifier_is_right::calculate_nullifier;
pub(super) use signing_key_is_mine::calculate_randomized_key;

use crate::backend::halo2_gadgets::poseidon::{
    primitives::{ConstantLength, P128Pow5T3},
    Hash, Pow5Chip,
};
use crate::backend::halo2_proofs::{circuit::Layouter, plonk};
use crate::backend::pasta_curves::pallas;

use super::{shared_values::FieldCell, NameVoteConfig};

fn poseidon_hash<const INPUTS: usize>(
    config: &NameVoteConfig,
    mut layouter: impl Layouter<pallas::Base>,
    inputs: [FieldCell; INPUTS],
) -> Result<FieldCell, plonk::Error> {
    Hash::<_, _, P128Pow5T3, ConstantLength<INPUTS>, 3, 2>::init(
        Pow5Chip::construct(config.poseidon.clone()),
        layouter.namespace(|| "start"),
    )?
    .hash(layouter.namespace(|| "hash"), inputs)
}
