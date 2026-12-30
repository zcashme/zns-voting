use crate::backend::composition::{assign_free_advice, OrchardBaseFieldBases};
use crate::backend::halo2_gadgets::{
    ecc::{FixedPointBaseField, ScalarVar},
    utilities::lookup_range_check::LookupRangeCheck,
};
use crate::backend::halo2_proofs::{
    circuit::{Layouter, Value},
    plonk,
};
use crate::backend::pasta_curves::pallas;

use crate::{
    name_vote::{
        shared_values::{FieldCell, SharedValues},
        NameVoteConfig,
    },
    poll::MAX_OPTIONS,
};

pub(in crate::name_vote) type CiphertextCells = [FieldCell; 4];

pub(in crate::name_vote) fn calculate_ciphertexts(
    config: &NameVoteConfig,
    mut layouter: impl Layouter<pallas::Base>,
    shared: &SharedValues,
    randomness: [Value<pallas::Base>; MAX_OPTIONS],
) -> Result<[CiphertextCells; MAX_OPTIONS], plonk::Error> {
    let generator =
        FixedPointBaseField::from_inner(config.ecc_chip(), OrchardBaseFieldBases::SpendAuthGBase);
    let mut ciphertexts = Vec::with_capacity(MAX_OPTIONS);
    for (index, (bit, randomness)) in shared.bits.iter().zip(randomness).enumerate() {
        let r = assign_free_advice(
            layouter.namespace(|| format!("witness r {index}")),
            config.advice[0],
            randomness,
        )?;

        config.nonzero.constrain_nonzero(
            layouter.namespace(|| format!("r {index} is not zero")),
            "El Gamal randomness != 0",
            &r,
        )?;

        let c1 = generator
            .clone()
            .mul(layouter.namespace(|| format!("[r {index}] G")), r.clone())?;

        let scalar = ScalarVar::from_base(
            config.ecc_chip(),
            layouter.namespace(|| format!("r {index} as a scalar")),
            &r,
        )?;
        let (mask, _) = shared
            .ea_pk
            .mul(layouter.namespace(|| format!("[r {index}] ea_pk")), scalar)?;

        config.range_check.copy_short_check(
            layouter.namespace(|| format!("bit {index} is 0 or 1")),
            bit.clone(),
            1,
        )?;
        let bit_point = generator.clone().mul(
            layouter.namespace(|| format!("[bit {index}] G")),
            bit.clone(),
        )?;
        let c2 = mask.add(
            layouter.namespace(|| format!("[bit {index}] G + [r {index}] ea_pk")),
            &bit_point,
        )?;

        ciphertexts.push([
            c1.inner().x(),
            c1.inner().y(),
            c2.inner().x(),
            c2.inner().y(),
        ]);
    }
    Ok(ciphertexts.try_into().expect("one ciphertext for each bit"))
}
