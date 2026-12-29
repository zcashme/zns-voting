use zns_voting_circuit::backend::pasta_curves::{
    arithmetic::CurveAffine,
    group::{ff::PrimeField, Curve, Group},
    pallas,
};
use zns_voting_circuit::backend::sinsemilla::CommitDomain;
use zns_voting_circuit::hashes::{voter_tree_parent, NULLIFIER_LABEL, VOTER_ENTRY_LABEL};

#[derive(Clone, Debug)]
pub struct HiddenValues {
    pub ak: pallas::Affine,
    pub nk: pallas::Base,
    pub rivk: pallas::Scalar,
    pub alpha: pallas::Scalar,
    pub g_d: pallas::Affine,
    pub pk_d: pallas::Affine,
    pub entry_number: pallas::Base,
    pub is_right_child: [bool; 20],
    pub siblings: [pallas::Base; 20],
}

#[derive(Clone, Copy, Debug)]
pub struct PublicValues {
    pub root: pallas::Base,
    pub poll_id: pallas::Base,
    pub nullifier: pallas::Base,
    pub rk: [pallas::Base; 2],
}

impl PublicValues {
    pub fn fitting(hidden: &HiddenValues, poll_id: pallas::Base) -> Self {
        Self {
            root: voter_list_root(hidden),
            poll_id,
            nullifier: nullifier(hidden, poll_id),
            rk: coordinates(randomized_key(hidden)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Requirement {
    AddressIsMine,
    EntryIsListed,
    NullifierIsRight,
    SigningKeyIsMine,
}

pub fn broken_requirements(hidden: &HiddenValues, public: &PublicValues) -> Vec<Requirement> {
    [
        (Requirement::AddressIsMine, address_is_mine(hidden)),
        (Requirement::EntryIsListed, entry_is_listed(hidden, public)),
        (
            Requirement::NullifierIsRight,
            nullifier_is_right(hidden, public),
        ),
        (
            Requirement::SigningKeyIsMine,
            signing_key_is_mine(hidden, public),
        ),
    ]
    .into_iter()
    .filter_map(|(requirement, holds)| (!holds).then_some(requirement))
    .collect()
}

fn address_is_mine(hidden: &HiddenValues) -> bool {
    let [ak_x, _] = coordinates(hidden.ak);
    let ak_and_nk = [ak_x, hidden.nk].into_iter().flat_map(|element| {
        let bytes = element.to_repr();
        (0..255).map(move |bit| bytes[bit / 8] >> (bit % 8) & 1 == 1)
    });
    let ivk = CommitDomain::new("z.cash:Orchard-CommitIvk")
        .short_commit(ak_and_nk, &hidden.rivk)
        .unwrap();
    let ivk = pallas::Scalar::from_repr(ivk.to_repr()).unwrap();
    hidden.pk_d == (hidden.g_d * ivk).to_affine()
}

fn entry_is_listed(hidden: &HiddenValues, public: &PublicValues) -> bool {
    public.root == voter_list_root(hidden)
}

fn nullifier_is_right(hidden: &HiddenValues, public: &PublicValues) -> bool {
    public.nullifier == nullifier(hidden, public.poll_id)
}

fn signing_key_is_mine(hidden: &HiddenValues, public: &PublicValues) -> bool {
    let rk = randomized_key(hidden);
    !bool::from(pallas::Point::from(rk).is_identity()) && public.rk == coordinates(rk)
}

fn voter_list_root(hidden: &HiddenValues) -> pallas::Base {
    let [g_d_x, g_d_y] = coordinates(hidden.g_d);
    let [pk_d_x, pk_d_y] = coordinates(hidden.pk_d);
    let label = label(VOTER_ENTRY_LABEL);
    let mut hash = poseidon([label, hidden.entry_number, g_d_x, g_d_y, pk_d_x, pk_d_y]);
    for (is_right_child, sibling) in hidden.is_right_child.into_iter().zip(hidden.siblings) {
        hash = if is_right_child {
            voter_tree_parent(sibling, hash)
        } else {
            voter_tree_parent(hash, sibling)
        };
    }
    hash
}

fn nullifier(hidden: &HiddenValues, poll_id: pallas::Base) -> pallas::Base {
    poseidon([
        label(NULLIFIER_LABEL),
        hidden.nk,
        poll_id,
        hidden.entry_number,
    ])
}

fn randomized_key(hidden: &HiddenValues) -> pallas::Affine {
    let generator = zns_voting_circuit::backend::composition::OrchardFixedBasesFull::SpendAuthG;
    let generator =
        zns_voting_circuit::backend::halo2_gadgets::ecc::chip::FixedPoint::generator(&generator);
    (hidden.ak + generator * hidden.alpha).to_affine()
}

fn label(label: &[u8; 16]) -> pallas::Base {
    pallas::Base::from_u128(u128::from_le_bytes(*label))
}

fn coordinates(point: pallas::Affine) -> [pallas::Base; 2] {
    let coordinates = point.coordinates().unwrap();
    [*coordinates.x(), *coordinates.y()]
}

fn poseidon<const INPUTS: usize>(inputs: [pallas::Base; INPUTS]) -> pallas::Base {
    use zns_voting_circuit::backend::halo2_gadgets::poseidon::primitives::{
        ConstantLength, Hash, P128Pow5T3,
    };
    Hash::<_, P128Pow5T3, ConstantLength<INPUTS>, 3, 2>::init().hash(inputs)
}
