use crate::backend::halo2_gadgets::poseidon::primitives::{
    self as poseidon, ConstantLength, P128Pow5T3,
};
use crate::backend::orchard::Address;
use crate::backend::pasta_curves::{
    arithmetic::CurveAffine,
    group::{
        ff::{FromUniformBytes, PrimeField},
        Curve,
    },
    pallas,
};
use crate::backend::{diversified_base, transmission_key, transmission_point};

pub const NAME_LABEL: &[u8; 16] = b"ZNS_Name_Vote_Nm";
pub const ROUND_LABEL: &[u8; 16] = b"ZNS_Name_Vote_Rd";
pub const POLL_ID_LABEL: &[u8; 16] = b"ZNS_Name_Vote_Id";
pub const VOTER_ENTRY_LABEL: &[u8; 16] = b"ZNS_Name_Vote_Lf";
pub const NULLIFIER_LABEL: &[u8; 16] = b"ZNS_Name_Vote_Nf";
pub const BALLOT_SIGNATURE_LABEL: &[u8; 16] = b"ZNS_Name_Vote_Sg";

/// Takes the name without `.zec`.
pub fn name_to_field(name: &str) -> pallas::Base {
    hash_to_field(NAME_LABEL, name.as_bytes())
}

pub(crate) fn hash_to_field(label: &[u8; 16], message: &[u8]) -> pallas::Base {
    let digest = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(label)
        .hash(message);
    pallas::Base::from_uniform_bytes(digest.as_array())
}

pub fn voter_entry_hash(name: pallas::Base, address: &Address) -> pallas::Base {
    poseidon_hash(voter_entry_inputs(
        label_to_field(VOTER_ENTRY_LABEL),
        name,
        coordinates(*diversified_base(address)),
        coordinates(*transmission_point(&transmission_key(address))),
    ))
}

pub fn voter_tree_parent(left: pallas::Base, right: pallas::Base) -> pallas::Base {
    poseidon_hash([left, right])
}

pub(crate) fn vote_nullifier(
    nullifier_deriving_key: pallas::Base,
    poll_id: pallas::Base,
    name: pallas::Base,
) -> pallas::Base {
    poseidon_hash(nullifier_inputs(
        label_to_field(NULLIFIER_LABEL),
        nullifier_deriving_key,
        poll_id,
        name,
    ))
}

pub(crate) fn voter_entry_inputs<Element>(
    label: Element,
    name: Element,
    [diversified_base_x, diversified_base_y]: [Element; 2],
    [transmission_key_x, transmission_key_y]: [Element; 2],
) -> [Element; 6] {
    [
        label,
        name,
        diversified_base_x,
        diversified_base_y,
        transmission_key_x,
        transmission_key_y,
    ]
}

pub(crate) fn nullifier_inputs<Element>(
    label: Element,
    nullifier_deriving_key: Element,
    poll_id: Element,
    name: Element,
) -> [Element; 4] {
    [label, nullifier_deriving_key, poll_id, name]
}

pub(crate) fn label_to_field(label: &[u8; 16]) -> pallas::Base {
    pallas::Base::from_u128(u128::from_le_bytes(*label))
}

pub(crate) fn coordinates(point: pallas::Point) -> [pallas::Base; 2] {
    let affine = point.to_affine().coordinates().expect("not the identity");
    [*affine.x(), *affine.y()]
}

fn poseidon_hash<const INPUTS: usize>(inputs: [pallas::Base; INPUTS]) -> pallas::Base {
    poseidon::Hash::<_, P128Pow5T3, ConstantLength<INPUTS>, 3, 2>::init().hash(inputs)
}
