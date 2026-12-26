use halo2_gadgets::ecc::{ScalarFixed, ScalarVar};
use halo2_proofs::{
    circuit::{Layouter, Value},
    plonk,
};
use orchard::circuit::commit_ivk::gadgets::commit_ivk;
use pasta_curves::pallas;

use crate::name_vote::{shared_values::SharedValues, NameVoteConfig};

pub(in crate::name_vote) fn check_address_is_mine(
    config: &NameVoteConfig,
    mut layouter: impl Layouter<pallas::Base>,
    shared: &SharedValues,
    commit_ivk_randomness: Value<pallas::Scalar>,
) -> Result<(), plonk::Error> {
    let commit_ivk_randomness = ScalarFixed::new(
        config.ecc_chip(),
        layouter.namespace(|| "rivk"),
        commit_ivk_randomness,
    )?;
    let incoming_viewing_key = commit_ivk(
        config.sinsemilla_chip(),
        config.ecc_chip(),
        config.commit_ivk_chip(),
        layouter.namespace(|| "CommitIvk"),
        shared.spend_validating_key.extract_p().inner().clone(),
        shared.nullifier_deriving_key.clone(),
        commit_ivk_randomness,
    )?;
    let incoming_viewing_key = ScalarVar::from_base(
        config.ecc_chip(),
        layouter.namespace(|| "ivk"),
        incoming_viewing_key.inner(),
    )?;
    let (derived_transmission_key, _) = shared
        .diversified_base
        .mul(layouter.namespace(|| "[ivk] g_d"), incoming_viewing_key)?;
    derived_transmission_key
        .constrain_equal(layouter.namespace(|| "pk_d"), &shared.transmission_key)
}
