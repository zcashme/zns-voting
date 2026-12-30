use zns_voting_circuit::backend::pasta_curves::{
    arithmetic::CurveAffine,
    group::{ff::PrimeField, Curve, Group},
    pallas,
};
use zns_voting_circuit::backend::sinsemilla::CommitDomain;
use zns_voting_circuit::elgamal;
use zns_voting_circuit::hashes::{voter_tree_parent, NULLIFIER_LABEL, VOTER_ENTRY_LABEL};
use zns_voting_circuit::poll::MAX_OPTIONS;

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
    pub ea_pk: pallas::Affine,
    /// What the wallet claims to encrypt. An honest one is 0 or 1.
    pub bits: [pallas::Base; MAX_OPTIONS],
    pub randomness: [pallas::Base; MAX_OPTIONS],
}

#[derive(Clone, Copy, Debug)]
pub struct PublicValues {
    pub root: pallas::Base,
    pub poll_id: pallas::Base,
    pub nullifier: pallas::Base,
    pub rk: [pallas::Base; 2],
    pub ea_pk: [pallas::Base; 2],
    /// `c1.x`, `c1.y`, `c2.x`, `c2.y` of each ciphertext.
    pub ciphertexts: [[pallas::Base; 4]; MAX_OPTIONS],
}

impl PublicValues {
    pub fn fitting(hidden: &HiddenValues, poll_id: pallas::Base) -> Self {
        Self {
            root: voter_list_root(hidden),
            poll_id,
            nullifier: nullifier(hidden, poll_id),
            rk: coordinates(randomized_key(hidden)),
            ea_pk: coordinates(hidden.ea_pk),
            ciphertexts: ciphertexts(hidden),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Requirement {
    AddressIsMine,
    EntryIsListed,
    NullifierIsRight,
    SigningKeyIsMine,
    BitsAreEncrypted,
    AtMostOneBit,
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
        (
            Requirement::BitsAreEncrypted,
            bits_are_encrypted(hidden, public),
        ),
        (Requirement::AtMostOneBit, at_most_one_bit(hidden)),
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

/// Every bit is 0 or 1, no randomness is zero, the key is the public one, and each public
/// ciphertext is `[r] G` and `[bit] G + [r] ea_pk`.
fn bits_are_encrypted(hidden: &HiddenValues, public: &PublicValues) -> bool {
    let is_bit = |bit: &pallas::Base| *bit == pallas::Base::zero() || *bit == pallas::Base::one();
    let is_zero = |randomness: &pallas::Base| *randomness == pallas::Base::zero();
    hidden.bits.iter().all(is_bit)
        && !hidden.randomness.iter().any(is_zero)
        && public.ea_pk == coordinates(hidden.ea_pk)
        && public.ciphertexts == ciphertexts(hidden)
}

fn at_most_one_bit(hidden: &HiddenValues) -> bool {
    let sum: pallas::Base = hidden.bits.iter().sum();
    sum == pallas::Base::zero() || sum == pallas::Base::one()
}

/// The circuit multiplies by base field elements. The identity has the coordinates (0, 0).
fn ciphertexts(hidden: &HiddenValues) -> [[pallas::Base; 4]; MAX_OPTIONS] {
    let as_scalar = |value: pallas::Base| pallas::Scalar::from_repr(value.to_repr()).unwrap();
    let generator = pallas::Point::from(elgamal::generator());
    core::array::from_fn(|index| {
        let r = as_scalar(hidden.randomness[index]);
        let c1 = generator * r;
        let c2 = generator * as_scalar(hidden.bits[index]) + hidden.ea_pk * r;
        let [[c1_x, c1_y], [c2_x, c2_y]] = [c1, c2].map(|point| {
            let coordinates = point.to_affine().coordinates();
            Option::from(coordinates.map(|point| [*point.x(), *point.y()])).unwrap_or_default()
        });
        [c1_x, c1_y, c2_x, c2_y]
    })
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
