mod support;

use support::*;
use zns_voter_list::backend::pasta_curves::pallas;
use zns_voter_list::{Network, RegistrySnapshot, TooManyVoters, VoterTree, MAX_VOTERS};
use zns_voting_circuit::{
    hashes::{name_to_field, voter_entry_hash, voter_tree_parent},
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

fn many_names(count: usize) -> Vec<(String, u8)> {
    (0..count)
        .map(|index| (format!("name{index}"), (index % 5) as u8 + 1))
        .collect()
}

fn tree_of(names_and_owners: &[(String, u8)]) -> VoterTree {
    let borrowed: Vec<_> = names_and_owners
        .iter()
        .map(|(name, owner)| (name.as_str(), *owner))
        .collect();
    voter_tree(&borrowed)
}

#[test]
fn the_root_is_the_one_the_definition_gives() {
    for count in [0, 1, 2, 3, 4, 5, 8, 17, 100] {
        let tree = tree_of(&many_names(count));
        let entries: Vec<_> = tree
            .voters()
            .iter()
            .map(|voter| voter_entry_hash(name_to_field(voter.name()), voter.address()))
            .collect();
        assert_eq!(tree.root(), root_by_definition(&entries), "{count} voters");
    }
}

#[test]
fn an_entry_is_the_circuits_hash_of_the_name_and_address() {
    let tree = voter_tree(&[("alice", 1)]);
    assert_eq!(
        tree.voters()[0].entry_hash(),
        voter_entry_hash(name_to_field("alice"), &orchard_address(1))
    );
}

#[test]
fn every_path_leads_to_the_root() {
    for count in [1, 2, 3, 7, 443] {
        let tree = tree_of(&many_names(count));
        for (position, voter) in tree.voters().iter().enumerate() {
            let path = tree.path(voter.name()).unwrap();
            assert_eq!(
                path.root(voter.entry_hash()),
                tree.root(),
                "{count} voters, position {position}"
            );
        }
    }
}

#[test]
fn a_path_belongs_to_one_voter_only() {
    let tree = voter_tree(&[("alice", 1), ("bob", 2), ("carol", 3)]);
    let alices_path = tree.path("alice").unwrap();
    assert_ne!(alices_path.root(tree.voters()[1].entry_hash()), tree.root());
    assert_ne!(
        tree.path("bob")
            .unwrap()
            .root(tree.voters()[0].entry_hash()),
        tree.root()
    );
}

#[test]
fn names_that_cannot_vote_have_no_path() {
    let mut registrations = registrations(&[("alice", 1)]);
    registrations.push(("sapling".into(), sapling_only_address()));
    let snapshot = RegistrySnapshot::new(Network::Main, registrations).unwrap();
    let tree = VoterTree::new(&snapshot).unwrap();
    assert!(tree.path("alice").is_some());
    assert!(tree.path("sapling").is_none());
    assert!(tree.path("mallory").is_none());
    assert!(tree.path("alic").is_none());
    assert!(tree.path("alicex").is_none());
    assert!(tree.path("").is_none());
}

#[test]
fn a_path_from_the_tree_makes_a_proof_the_circuit_accepts() {
    let tree = voter_tree(&[("alice", 1), ("bob", 2), ("carol", 3), ("dave", 2)]);
    let poll_id = pallas::Base::from(9);
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let randomizer =
        <pallas::Scalar as zns_voter_list::backend::pasta_curves::group::ff::Field>::random(
            &mut rng,
        );
    let witness = NameVoteWitness::new(
        viewing_key(3),
        orchard_address(3),
        name_to_field("carol"),
        tree.path("carol").unwrap(),
        randomizer,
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

fn snapshot_of_one_owner(voter_count: usize) -> RegistrySnapshot {
    let address = address_of(1);
    let registrations = (0..voter_count).map(|index| (format!("n{index}"), address.clone()));
    RegistrySnapshot::new(Network::Main, registrations).unwrap()
}

#[test]
fn one_voter_more_than_a_full_tree_is_refused() {
    let too_many = snapshot_of_one_owner(MAX_VOTERS + 1);
    assert_eq!(VoterTree::new(&too_many).unwrap_err(), TooManyVoters);
}

#[test]
#[ignore = "hashes a million voters, which takes a minute"]
fn a_full_tree_works() {
    let tree = VoterTree::new(&snapshot_of_one_owner(MAX_VOTERS)).unwrap();
    for position in [0, 1, MAX_VOTERS / 2, MAX_VOTERS - 1] {
        let voter = &tree.voters()[position];
        let path = tree.path(voter.name()).unwrap();
        assert_eq!(
            path.root(voter.entry_hash()),
            tree.root(),
            "position {position}"
        );
    }
}
