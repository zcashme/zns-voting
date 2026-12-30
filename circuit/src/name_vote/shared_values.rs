use crate::backend::composition::{assign_free_advice, OrchardFixedBases};
use crate::backend::halo2_gadgets::ecc::{chip::EccChip, NonIdentityPoint};
use crate::backend::halo2_proofs::{
    circuit::{AssignedCell, Layouter},
    plonk,
};
use crate::backend::pasta_curves::pallas;

use super::{statement::public_input_row, NameVoteCircuit, NameVoteConfig};
use crate::{
    hashes::{label_to_field, NULLIFIER_LABEL, VOTER_ENTRY_LABEL},
    poll::MAX_OPTIONS,
};

pub(super) type FieldCell = AssignedCell<pallas::Base, pallas::Base>;

pub(super) type PointCells = NonIdentityPoint<pallas::Affine, EccChip<OrchardFixedBases>>;

pub(super) struct SharedValues {
    pub(super) spend_validating_key: PointCells,
    pub(super) nullifier_deriving_key: FieldCell,
    pub(super) entry_number: FieldCell,
    pub(super) diversified_base: PointCells,
    pub(super) transmission_key: PointCells,
    pub(super) ea_pk: PointCells,
    /// One for each option: 1 if the vote is for it.
    pub(super) bits: [FieldCell; MAX_OPTIONS],
    pub(super) public_poll_id: FieldCell,
    pub(super) voter_entry_label: FieldCell,
    pub(super) nullifier_label: FieldCell,
}

impl SharedValues {
    pub(super) fn place(
        circuit: &NameVoteCircuit,
        config: &NameVoteConfig,
        layouter: &mut impl Layouter<pallas::Base>,
    ) -> Result<Self, plonk::Error> {
        let ecc_chip = config.ecc_chip();
        let spend_validating_key = NonIdentityPoint::new(
            ecc_chip.clone(),
            layouter.namespace(|| "witness ak"),
            circuit.spend_validating_key,
        )?;
        let diversified_base = NonIdentityPoint::new(
            ecc_chip.clone(),
            layouter.namespace(|| "witness g_d"),
            circuit.diversified_base,
        )?;
        let transmission_key = NonIdentityPoint::new(
            ecc_chip.clone(),
            layouter.namespace(|| "witness pk_d"),
            circuit.transmission_key,
        )?;
        let ea_pk = NonIdentityPoint::new(
            ecc_chip,
            layouter.namespace(|| "witness ea_pk"),
            circuit.ea_pk,
        )?;
        let mut bits = Vec::with_capacity(MAX_OPTIONS);
        {
            let mut layouter = layouter.namespace(|| "witness bits");
            for (index, bit) in circuit.bits.into_iter().enumerate() {
                bits.push(assign_free_advice(
                    layouter.namespace(|| format!("bit {index}")),
                    config.advice[0],
                    bit,
                )?);
            }
        }
        let bits = bits.try_into().expect("one bit for each option");
        let nullifier_deriving_key = assign_free_advice(
            layouter.namespace(|| "witness nk"),
            config.advice[0],
            circuit.nullifier_deriving_key,
        )?;
        let entry_number = assign_free_advice(
            layouter.namespace(|| "witness entry number"),
            config.advice[0],
            circuit.entry_number,
        )?;
        let [voter_entry_label, nullifier_label, public_poll_id] = layouter.assign_region(
            || "labels and poll ID",
            |mut region| {
                Ok([
                    region.assign_advice_from_constant(
                        || "voter entry label",
                        config.advice[0],
                        0,
                        label_to_field(VOTER_ENTRY_LABEL),
                    )?,
                    region.assign_advice_from_constant(
                        || "nullifier label",
                        config.advice[1],
                        0,
                        label_to_field(NULLIFIER_LABEL),
                    )?,
                    region.assign_advice_from_instance(
                        || "poll ID",
                        config.public_inputs,
                        public_input_row::POLL_ID,
                        config.advice[2],
                        0,
                    )?,
                ])
            },
        )?;
        Ok(Self {
            spend_validating_key,
            nullifier_deriving_key,
            entry_number,
            diversified_base,
            transmission_key,
            ea_pk,
            bits,
            public_poll_id,
            voter_entry_label,
            nullifier_label,
        })
    }
}

pub(super) fn coordinate_cells(point: &PointCells) -> [FieldCell; 2] {
    [point.inner().x(), point.inner().y()]
}
