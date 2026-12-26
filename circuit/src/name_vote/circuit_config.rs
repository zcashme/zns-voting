use crate::backend::composition::{
    CommitIvkChip, CommitIvkConfig, OrchardCommitDomains, OrchardFixedBases, OrchardHashDomains,
};
use crate::backend::halo2_gadgets::{
    ecc::{
        chip::{EccChip, EccConfig},
        CircuitVersion,
    },
    poseidon::{primitives::P128Pow5T3, Pow5Chip, Pow5Config},
    sinsemilla::chip::{SinsemillaChip, SinsemillaConfig},
    utilities::{
        cond_swap::{CondSwapChip, CondSwapConfig},
        lookup_range_check::{LookupRangeCheck, LookupRangeCheckConfig},
    },
};
use crate::backend::halo2_proofs::plonk::{Advice, Column, ConstraintSystem, Instance};
use crate::backend::pasta_curves::pallas;

#[derive(Clone, Debug)]
pub struct NameVoteConfig {
    pub(super) public_inputs: Column<Instance>,
    pub(super) advice: [Column<Advice>; 10],
    pub(super) poseidon: Pow5Config<pallas::Base, 3, 2>,
    pub(super) swap: CondSwapConfig,
    pub(super) sinsemilla:
        SinsemillaConfig<OrchardHashDomains, OrchardCommitDomains, OrchardFixedBases>,
    ecc: EccConfig<OrchardFixedBases>,
    commit_ivk: CommitIvkConfig,
}

impl NameVoteConfig {
    pub(super) fn configure(meta: &mut ConstraintSystem<pallas::Base>) -> Self {
        let advice: [Column<Advice>; 10] = core::array::from_fn(|_| meta.advice_column());
        for column in advice {
            meta.enable_equality(column);
        }
        let public_inputs = meta.instance_column();
        meta.enable_equality(public_inputs);

        let range_table = meta.lookup_table_column();
        let sinsemilla_table = (
            range_table,
            meta.lookup_table_column(),
            meta.lookup_table_column(),
        );
        let fixed: [_; 8] = core::array::from_fn(|_| meta.fixed_column());
        meta.enable_constant(fixed[0]);

        let [a0, a1, a2, a3, a4, a5, a6, a7, a8, a9] = advice;
        let [f0, _, f2, f3, f4, f5, f6, f7] = fixed;
        let range_check = LookupRangeCheckConfig::configure(meta, a9, range_table);
        Self {
            public_inputs,
            advice,
            ecc: EccChip::<OrchardFixedBases>::configure(meta, advice, fixed, range_check),
            poseidon: Pow5Chip::configure::<P128Pow5T3>(
                meta,
                [a6, a7, a8],
                a5,
                [f2, f3, f4],
                [f5, f6, f7],
            ),
            sinsemilla: SinsemillaChip::configure(
                meta,
                [a0, a1, a2, a3, a4],
                a6,
                f0,
                sinsemilla_table,
                range_check,
                false,
            ),
            commit_ivk: CommitIvkChip::configure(meta, advice),
            swap: CondSwapChip::configure(meta, [a0, a1, a2, a3, a4]),
        }
    }

    pub(super) fn ecc_chip(&self) -> EccChip<OrchardFixedBases> {
        EccChip::construct(self.ecc.clone(), CircuitVersion::AnchoredBase)
    }

    pub(super) fn sinsemilla_chip(
        &self,
    ) -> SinsemillaChip<OrchardHashDomains, OrchardCommitDomains, OrchardFixedBases> {
        SinsemillaChip::construct(self.sinsemilla.clone())
    }

    pub(super) fn commit_ivk_chip(&self) -> CommitIvkChip {
        CommitIvkChip::construct(self.commit_ivk.clone())
    }
}
