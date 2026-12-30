mod support;

use support::*;
use zns_voter_list::backend::pasta_curves::pallas;
use zns_voter_list::{Network, VoterListError, VoterTree, MAX_VOTERS};
use zns_voting_circuit::{
    hashes::{voter_entry_hash, voter_tree_parent},
    name_vote::{NameVoteProvingKey, NameVoteVerifyingKey, NameVoteWitness, VOTER_TREE_DEPTH},
};

/// The tree as the formal proof defines it: a level's slot is the parent of two slots below, and
/// a bottom slot is a voter's entry, or zero when there is none.
fn root_by_definition(entries: &[pallas::Base]) -> pallas::Base {
    fn subtree(entries: &[pallas::Base], first_slot: usize, level: usize) -> pallas::Base {
        if level == 0 {
            return entries
                .get(first_slot)
                .copied()
                .unwrap_or(pallas::Base::zero());
        }
        let half = 1 << (level - 1);
        let left = subtree(entries, first_slot, level - 1);
        let right = if first_slot + half < entries.len() || level - 1 < 4 {
            subtree(entries, first_slot + half, level - 1)
        } else {
            empty_subtree(level - 1)
        };
        voter_tree_parent(left, right)
    }
    fn empty_subtree(level: usize) -> pallas::Base {
        (0..level).fold(pallas::Base::zero(), |child, _| {
            voter_tree_parent(child, child)
        })
    }
    if entries.is_empty() {
        return empty_subtree(VOTER_TREE_DEPTH);
    }
    subtree(entries, 0, VOTER_TREE_DEPTH)
}

fn many_owners(count: usize) -> Vec<u8> {
    (0..count).map(|index| (index % 5) as u8 + 1).collect()
}

fn entries(tree: &VoterTree) -> Vec<pallas::Base> {
    (0..)
        .zip(tree.addresses())
        .map(|(entry_number, address)| voter_entry_hash(entry_number, address))
        .collect()
}

#[test]
fn the_root_is_the_one_the_definition_gives() {
    for count in [0, 1, 2, 3, 4, 5, 8, 17, 100] {
        let tree = voter_tree(&many_owners(count));
        let entries = entries(&tree);
        assert_eq!(entries.len(), count);
        assert_eq!(tree.root(), root_by_definition(&entries), "{count} voters");
    }
}

#[test]
fn every_path_leads_to_the_root() {
    for count in [1, 2, 3, 7, 443] {
        let tree = voter_tree(&many_owners(count));
        for (entry_number, entry) in (0..).zip(entries(&tree)) {
            let path = tree.path(entry_number).unwrap();
            assert_eq!(path.position(), entry_number);
            assert_eq!(
                path.root(entry),
                tree.root(),
                "{count} voters, entry {entry_number}"
            );
        }
    }
}

#[test]
fn a_path_belongs_to_one_entry_only() {
    // Entries 0 and 1 have the same address.
    let tree = voter_tree(&[1, 1, 2]);
    let entries = entries(&tree);
    for (entry_number, _) in (0..).zip(&entries) {
        let path = tree.path(entry_number).unwrap();
        for (another, entry) in (0..).zip(&entries) {
            assert_eq!(path.root(*entry) == tree.root(), another == entry_number);
        }
    }
}

#[test]
fn a_number_that_is_not_on_the_list_has_no_path() {
    let tree = voter_tree(&[1, 2, 3]);
    assert!(tree.path(2).is_some());
    for entry_number in [3, 4, MAX_VOTERS as u32, u32::MAX] {
        assert!(tree.path(entry_number).is_none(), "{entry_number}");
    }
    assert!(voter_tree(&[]).path(0).is_none());
}

#[test]
fn a_path_from_the_tree_makes_a_proof_the_circuit_accepts() {
    let tree = voter_tree(&[1, 2, 3, 2]);
    let poll_id = pallas::Base::from(9);
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let randomizer =
        <pallas::Scalar as zns_voter_list::backend::pasta_curves::group::ff::Field>::random(
            &mut rng,
        );
    let ea_pk = {
        use zns_voter_list::backend::pasta_curves::group::{Curve, GroupEncoding};
        let generator = pallas::Point::from(zns_voting_circuit::elgamal::generator());
        let point = (generator * pallas::Scalar::from(13)).to_affine();
        zns_voting_circuit::elgamal::EaPk::from_bytes(point.to_bytes()).unwrap()
    };
    let witness = NameVoteWitness::new(
        viewing_key(3),
        orchard_address(3),
        tree.path(2).unwrap(),
        randomizer,
        zns_voting_circuit::name_vote::HiddenVote::new(ea_pk, Some(1), rng).unwrap(),
    )
    .unwrap();
    let (statement, proof) = NameVoteProvingKey::build()
        .prove(&witness, poll_id, rng)
        .unwrap();
    assert_eq!(statement.voter_list_root, tree.root());
    NameVoteVerifyingKey::build()
        .verify(&statement, &proof)
        .unwrap();
}

fn list_of_one_owner(voter_count: usize) -> Result<VoterTree, VoterListError> {
    VoterTree::new(Network::Main, vec![address_of(1); voter_count])
}

#[test]
fn one_voter_more_than_a_full_tree_is_refused() {
    assert!(matches!(
        list_of_one_owner(MAX_VOTERS + 1).unwrap_err(),
        VoterListError::TooManyVoters
    ));
}

#[test]
#[ignore = "hashes a million voters, which takes a minute"]
fn a_full_tree_works() {
    let tree = list_of_one_owner(MAX_VOTERS).unwrap();
    let last = MAX_VOTERS as u32 - 1;
    for entry_number in [0, 1, last / 2, last] {
        let path = tree.path(entry_number).unwrap();
        let entry = voter_entry_hash(entry_number, &orchard_address(1));
        assert_eq!(path.root(entry), tree.root(), "entry {entry_number}");
    }
}
