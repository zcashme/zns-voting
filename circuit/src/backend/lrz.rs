//! The librustzcash crates, under the names `voting-crypto-deps` gives the Zakura ones.

pub use {::halo2_gadgets, ::halo2_proofs, ::orchard, ::pasta_curves, ::sinsemilla, ::zip32};

use orchard::{
    keys::{
        CommitIvkRandomness, DiversifiedTransmissionKey, FullViewingKey, NullifierDerivingKey,
        Scope, SpendAuthorizingKey, SpendValidatingKey, SpendingKey,
    },
    spec::NonIdentityPallasPoint,
    Address,
};
use pasta_curves::{group::ff::PrimeField, pallas};

pub mod composition {
    pub use super::orchard::{
        circuit::{
            commit_ivk::{gadgets::commit_ivk, CommitIvkChip, CommitIvkConfig},
            gadget::{
                add_chip::{AddChip, AddConfig},
                assign_free_advice, AddInstruction,
            },
        },
        constants::{
            OrchardBaseFieldBases, OrchardCommitDomains, OrchardFixedBases, OrchardFixedBasesFull,
            OrchardHashDomains,
        },
    };
}

/// The number or point a key holds, as the circuit uses it.
pub trait CircuitValue {
    type Value;
    fn circuit_value(&self) -> Self::Value;
}

impl CircuitValue for NullifierDerivingKey {
    type Value = pallas::Base;
    fn circuit_value(&self) -> pallas::Base {
        self.inner()
    }
}

impl CircuitValue for CommitIvkRandomness {
    type Value = pallas::Scalar;
    fn circuit_value(&self) -> pallas::Scalar {
        self.inner()
    }
}

impl CircuitValue for SpendValidatingKey {
    type Value = pallas::Point;
    fn circuit_value(&self) -> pallas::Point {
        self.into()
    }
}

pub fn nullifier_key(viewing_key: &FullViewingKey) -> NullifierDerivingKey {
    *viewing_key.nk()
}

pub fn viewing_randomness(viewing_key: &FullViewingKey, scope: Scope) -> CommitIvkRandomness {
    viewing_key.rivk(scope)
}

pub fn diversified_base(address: &Address) -> NonIdentityPallasPoint {
    address.g_d()
}

pub fn transmission_key(address: &Address) -> DiversifiedTransmissionKey {
    *address.pk_d()
}

pub fn transmission_point(key: &DiversifiedTransmissionKey) -> NonIdentityPallasPoint {
    key.inner()
}

pub fn spend_auth_randomizer(randomizer: &pallas::Scalar) -> pallas::Scalar {
    *randomizer
}

/// The secret number behind a wallet's signing key.
pub fn spend_authorizing_scalar(spending_key: &SpendingKey) -> pallas::Scalar {
    let unmasked = SpendAuthorizingKey::from(spending_key).randomize(&pallas::Scalar::zero());
    pallas::Scalar::from_repr(unmasked.to_bytes()).expect("a signing key holds a scalar")
}
