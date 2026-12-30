use core::fmt;

use crate::backend::halo2_gadgets::sinsemilla::chip::SinsemillaChip;
use crate::backend::halo2_proofs::{
    circuit::{floor_planner, Layouter, Value},
    plonk::{self, ConstraintSystem},
};
use crate::backend::orchard::keys::SpendValidatingKey;
use crate::backend::pasta_curves::{group::Curve, pallas};
use crate::backend::{
    diversified_base, nullifier_key, transmission_key, transmission_point, viewing_randomness,
    CircuitValue,
};

use super::{
    checks::{
        calculate_ciphertexts, calculate_nullifier, calculate_randomized_key,
        calculate_voter_entry, calculate_voter_list_root, check_address_is_mine,
        check_at_most_one_bit,
    },
    shared_values::SharedValues,
    statement::public_input_row,
    NameVoteConfig, NameVoteWitness, VOTER_TREE_DEPTH,
};
use crate::poll::MAX_OPTIONS;

pub const CIRCUIT_SIZE_LOG2: u32 = 12;

#[derive(Clone, Default)]
pub struct NameVoteCircuit {
    pub spend_validating_key: Value<pallas::Affine>,
    pub nullifier_deriving_key: Value<pallas::Base>,
    pub commit_ivk_randomness: Value<pallas::Scalar>,
    pub randomizer: Value<pallas::Scalar>,
    pub diversified_base: Value<pallas::Affine>,
    pub transmission_key: Value<pallas::Affine>,
    pub entry_number: Value<pallas::Base>,
    pub is_right_child: [Value<bool>; VOTER_TREE_DEPTH],
    pub siblings: [Value<pallas::Base>; VOTER_TREE_DEPTH],
    pub ea_pk: Value<pallas::Affine>,
    /// One for each option: 1 if the vote is for it, 0 if not.
    pub bits: [Value<pallas::Base>; MAX_OPTIONS],
    pub randomness: [Value<pallas::Base>; MAX_OPTIONS],
}

impl From<&NameVoteWitness> for NameVoteCircuit {
    fn from(witness: &NameVoteWitness) -> Self {
        let viewing_key = &witness.viewing_key;
        let spend_validating_key = SpendValidatingKey::from(viewing_key.clone());
        Self {
            spend_validating_key: Value::known(spend_validating_key.circuit_value().to_affine()),
            nullifier_deriving_key: Value::known(nullifier_key(viewing_key).circuit_value()),
            commit_ivk_randomness: Value::known(
                viewing_randomness(viewing_key, witness.address_scope).circuit_value(),
            ),
            randomizer: Value::known(witness.randomizer),
            diversified_base: Value::known(diversified_base(&witness.address).to_affine()),
            transmission_key: Value::known(
                transmission_point(&transmission_key(&witness.address)).to_affine(),
            ),
            entry_number: Value::known(witness.entry_number()),
            is_right_child: witness.path.is_right_child().map(Value::known),
            siblings: witness.path.siblings().map(Value::known),
            ea_pk: Value::known(witness.vote.ea_pk.point()),
            bits: witness
                .vote
                .bits
                .map(|bit| Value::known(pallas::Base::from(u64::from(bit)))),
            randomness: witness
                .vote
                .randomness
                .map(|randomness| Value::known(randomness.value())),
        }
    }
}

impl fmt::Debug for NameVoteCircuit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NameVoteCircuit(hidden)")
    }
}

impl plonk::Circuit<pallas::Base> for NameVoteCircuit {
    type Config = NameVoteConfig;
    type FloorPlanner = floor_planner::V1;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<pallas::Base>) -> NameVoteConfig {
        NameVoteConfig::configure(meta)
    }

    fn synthesize(
        &self,
        config: NameVoteConfig,
        mut layouter: impl Layouter<pallas::Base>,
    ) -> Result<(), plonk::Error> {
        SinsemillaChip::load(config.sinsemilla.clone(), &mut layouter)?;
        let shared = SharedValues::place(self, &config, &mut layouter)?;

        check_address_is_mine(
            &config,
            layouter.namespace(|| "address is mine"),
            &shared,
            self.commit_ivk_randomness,
        )?;

        let voter_entry =
            calculate_voter_entry(&config, layouter.namespace(|| "voter entry"), &shared)?;
        let voter_list_root = calculate_voter_list_root(
            &config,
            layouter.namespace(|| "voter tree"),
            voter_entry,
            self.is_right_child,
            self.siblings,
        )?;

        let nullifier = calculate_nullifier(&config, layouter.namespace(|| "nullifier"), &shared)?;

        let [randomized_key_x, randomized_key_y] = calculate_randomized_key(
            &config,
            layouter.namespace(|| "randomized key"),
            &shared,
            self.randomizer,
        )?;

        let ciphertexts = calculate_ciphertexts(
            &config,
            layouter.namespace(|| "ciphertexts"),
            &shared,
            self.randomness,
        )?;
        check_at_most_one_bit(&config, layouter.namespace(|| "at most one bit"), &shared)?;

        for (calculated, row) in [
            (voter_list_root, public_input_row::VOTER_LIST_ROOT),
            (nullifier, public_input_row::NULLIFIER),
            (randomized_key_x, public_input_row::RANDOMIZED_KEY_X),
            (randomized_key_y, public_input_row::RANDOMIZED_KEY_Y),
            (shared.ea_pk.inner().x(), public_input_row::EA_PK_X),
            (shared.ea_pk.inner().y(), public_input_row::EA_PK_Y),
        ] {
            layouter.constrain_instance(calculated.cell(), config.public_inputs, row)?;
        }
        for (index, ciphertext) in ciphertexts.iter().enumerate() {
            for (coordinate, calculated) in ciphertext.iter().enumerate() {
                let row = public_input_row::CIPHERTEXTS + 4 * index + coordinate;
                layouter.constrain_instance(calculated.cell(), config.public_inputs, row)?;
            }
        }
        Ok(())
    }
}
