mod support;

use support::{fixtures::*, requirements::broken_requirements};
use zns_voting_circuit::backend::orchard::keys::SpendValidatingKey;
use zns_voting_circuit::backend::pasta_curves::pallas;
use zns_voting_circuit::{
    hashes::{name_to_field, voter_entry_hash},
    name_vote::{
        NameVoteProvingKey, NameVoteVerifyingKey, NameVoteWitness, VoterTreePath, WitnessError,
        VOTER_TREE_DEPTH,
    },
};

#[test]
fn owner_of_a_listed_name_can_prove_it() {
    let voter_list = VoterList::example();
    let proving_key = NameVoteProvingKey::build();
    let verifying_key = NameVoteVerifyingKey::build();
    for (voter, position) in [(alice(), 0), (alice(), 1), (bob(), 2), (alice(), 3)] {
        let witness = voter_list.witness(&voter, position);
        let (statement, proof) = proving_key
            .prove(&witness, poll_id("poll"), system_rng())
            .unwrap();
        assert_eq!(statement.voter_list_root, voter_list.root());
        assert_eq!(statement.poll_id, poll_id("poll"));
        verifying_key.verify(&statement, &proof).unwrap();
    }
}

#[test]
fn every_kind_of_position_works() {
    let last = (1 << VOTER_TREE_DEPTH) - 1;
    let voter = alice();
    let name = name_to_field("alice");
    let siblings = core::array::from_fn(|level| pallas::Base::from(level as u64 + 100));
    let single_bits = (0..VOTER_TREE_DEPTH).map(|level| 1 << level);
    for position in single_bits.chain([0, last, 0b1010_1010_1010_1010_1010]) {
        let path = VoterTreePath::new(position, siblings).unwrap();
        let expected_root = path.root(voter_entry_hash(name, &voter.address(0)));
        let witness = NameVoteWitness::new(
            voter.viewing_key.clone(),
            voter.address(0),
            name,
            path,
            random_scalar(),
        )
        .unwrap();
        let vote = Vote::new(&witness, poll_id("poll"));
        assert_eq!(vote.public.root, expected_root);
        assert_eq!(broken_requirements(&vote.hidden, &vote.public), []);
        assert!(vote.is_accepted(), "position {position}");
    }
}

#[test]
fn wallet_signs_with_the_key_in_the_statement() {
    let randomizer = random_scalar();
    let witness = VoterList::example().witness_with_randomizer(&alice(), 0, randomizer);
    let statement = witness.statement(poll_id("poll")).unwrap();
    let signature = alice()
        .signing_key
        .randomize(&spend_auth_randomizer(&randomizer))
        .sign(system_rng(), b"ballot");
    statement
        .randomized_key
        .as_verification_key()
        .verify(b"ballot", &signature)
        .unwrap();
    let expected = SpendValidatingKey::from(alice().viewing_key)
        .randomize(&spend_auth_randomizer(&randomizer));
    assert_eq!(statement.randomized_key.as_verification_key(), &expected);
}

#[test]
fn nullifier_depends_only_on_owner_poll_and_name() {
    let voter_list = VoterList::example();
    let nullifier = |voter: &Person, position, poll| {
        let witness = voter_list.witness(voter, position);
        witness.statement(poll_id(poll)).unwrap().nullifier
    };
    let alice_in_first_poll = nullifier(&alice(), 0, "first");
    assert_eq!(alice_in_first_poll, nullifier(&alice(), 0, "first"));
    assert_ne!(alice_in_first_poll, nullifier(&alice(), 0, "second"));
    assert_ne!(alice_in_first_poll, nullifier(&alice(), 1, "first"));
    assert_ne!(alice_in_first_poll, nullifier(&bob(), 2, "first"));

    let shorter_list =
        VoterList::new(&[("aaron", bob().address(0)), ("alice", alice().address(7))]);
    let moved = shorter_list.witness(&alice(), 1);
    assert_eq!(
        alice_in_first_poll,
        moved.statement(poll_id("first")).unwrap().nullifier
    );
}

#[test]
fn two_votes_by_one_owner_share_no_public_value_but_root_and_poll() {
    let voter_list = VoterList::example();
    let statement = |position| {
        let witness = voter_list.witness(&alice(), position);
        witness.statement(poll_id("poll")).unwrap()
    };
    let (first, second) = (statement(0), statement(1));
    assert_ne!(first.nullifier, second.nullifier);
    assert_ne!(first.randomized_key, second.randomized_key);
}

#[test]
fn wallet_is_told_early_about_impossible_votes() {
    let voter_list = VoterList::example();
    let someone_elses_address = NameVoteWitness::new(
        bob().viewing_key,
        alice().address(7),
        name_to_field("alice"),
        voter_list.path(0),
        random_scalar(),
    );
    assert_eq!(
        someone_elses_address.unwrap_err(),
        WitnessError::AddressNotOwned
    );
    assert_eq!(
        VoterTreePath::new(
            1 << VOTER_TREE_DEPTH,
            [pallas::Base::zero(); VOTER_TREE_DEPTH]
        )
        .unwrap_err(),
        WitnessError::PositionOutsideTree
    );
}

#[test]
fn hidden_values_are_not_printed() {
    let witness = VoterList::example().witness(&alice(), 0);
    assert_eq!(format!("{witness:?}"), "NameVoteWitness(hidden)");
}
