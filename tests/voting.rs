mod support;

use support::*;
use zns_voting::backend::pasta_curves::pallas;
use zns_voting::{
    ballot::{Ballot, BallotError},
    eligibility::owned_voters,
    poll::Round,
    vote::{Choice, ProvenBallot, VoteError},
    voter_list::VoterTree,
};

fn choice(entry_number: u32, question_number: u32, option_index: u32) -> Choice {
    Choice {
        entry_number,
        question_number,
        option_index,
    }
}

struct Poll {
    voter_tree: VoterTree,
    round: Round,
}

impl Poll {
    fn new() -> Self {
        let voter_tree = example_voter_tree();
        let round = example_round(&voter_tree);
        Self { voter_tree, round }
    }

    fn prove(&self, wallet: &Wallet, choice: Choice) -> Result<ProvenBallot, VoteError> {
        ProvenBallot::prove(
            &wallet.viewing_key(),
            &owned_voters(&wallet.viewing_key(), &self.voter_tree),
            &self.round,
            &ea_pk(),
            choice,
            proving_key(),
            system_rng(),
        )
    }

    fn ballot(&self, wallet: &Wallet, choice: Choice) -> Ballot {
        let proven = self.prove(wallet, choice).unwrap();
        let signature = wallet.sign(&proven.signing_request());
        proven.into_ballot(signature).unwrap()
    }
}

#[test]
fn a_ballot_made_by_the_wallet_counts() {
    let poll = Poll::new();
    for (wallet, entry_number) in [
        (alice(), ALICE),
        (alice(), ALICE2),
        (alice(), CAROL),
        (bob(), BOB),
    ] {
        let ballot = poll.ballot(&wallet, choice(entry_number, 2, 2));
        let sent = Ballot::from_bytes(&ballot.to_bytes()).unwrap();
        let nullifier = sent.check(&poll.round, &ea_pk(), verifying_key()).unwrap();
        assert_eq!(nullifier, ballot.fields.nullifier);
        assert_eq!(sent.fields.question_number, 2);
        assert_eq!(decrypted_option(&sent.fields.ciphertexts), Some(2));
    }
}

#[test]
fn one_entry_has_one_nullifier_per_question() {
    let poll = Poll::new();
    let nullifier = |entry_number, question_number, option_index| {
        let ballot = poll.ballot(
            &alice(),
            choice(entry_number, question_number, option_index),
        );
        ballot.fields.nullifier
    };
    assert_eq!(nullifier(ALICE, 1, 0), nullifier(ALICE, 1, 1));
    assert_ne!(nullifier(ALICE, 1, 0), nullifier(ALICE, 2, 0));
    assert_ne!(nullifier(ALICE, 1, 0), nullifier(ALICE2, 1, 0));
}

#[test]
fn every_ballot_has_a_fresh_mask() {
    let poll = Poll::new();
    let proven = [
        choice(ALICE, 1, 1),
        choice(ALICE, 1, 1),
        choice(ALICE, 2, 1),
        choice(ALICE2, 1, 1),
    ]
    .map(|choice| poll.prove(&alice(), choice).unwrap());
    let randomizers: Vec<pallas::Scalar> = proven
        .iter()
        .map(|proven| proven.signing_request().randomizer)
        .collect();
    let keys = proven.map(|proven| {
        let signature = alice().sign(&proven.signing_request());
        let ballot = proven.into_ballot(signature).unwrap();
        ballot.fields.randomized_key
    });
    for later in 0..4 {
        assert!(!randomizers[..later].contains(&randomizers[later]));
        assert!(!keys[..later].contains(&keys[later]));
    }
}

#[test]
fn a_wrong_signature_is_caught_in_the_wallet() {
    let poll = Poll::new();
    let proven = poll.prove(&alice(), choice(ALICE, 1, 1)).unwrap();
    let another = poll.prove(&alice(), choice(ALICE, 2, 1)).unwrap();
    for wrong in [
        bob().sign(&proven.signing_request()),
        alice().sign(&another.signing_request()),
    ] {
        assert_eq!(
            proven.clone().into_ballot(wrong).unwrap_err(),
            VoteError::InvalidSignature
        );
    }
    let signature = alice().sign(&proven.signing_request());
    proven.into_ballot(signature).unwrap();
}

#[test]
fn a_proven_ballot_survives_being_written_and_read() {
    let poll = Poll::new();
    let proven = poll.prove(&alice(), choice(ALICE, 3, 2)).unwrap();
    let bytes = proven.to_bytes();
    let read = ProvenBallot::from_bytes(&bytes).unwrap();
    assert_eq!(read.to_bytes(), bytes);
    let signature = alice().sign(&proven.signing_request());
    assert_eq!(
        read.into_ballot(signature).unwrap(),
        proven.into_ballot(signature).unwrap()
    );
    assert!(ProvenBallot::from_bytes(&bytes[1..]).is_none());
    assert!(ProvenBallot::from_bytes(&[bytes.as_slice(), &[0]].concat()).is_none());
}

#[test]
fn the_wallet_refuses_a_round_made_for_another_list() {
    let poll = Poll::new();
    let mut addresses = example_addresses();
    addresses.push(Wallet::new(9).address(0));
    let another_list = voter_tree(&addresses);
    let refusal = ProvenBallot::prove(
        &alice().viewing_key(),
        &owned_voters(&alice().viewing_key(), &another_list),
        &poll.round,
        &ea_pk(),
        choice(ALICE, 1, 1),
        proving_key(),
        system_rng(),
    );
    assert_eq!(refusal.unwrap_err(), VoteError::ListDoesNotMatchRound);
}

#[test]
fn the_wallet_refuses_what_the_chain_would_refuse() {
    let poll = Poll::new();
    for (choice, refusal) in [
        (choice(BOB, 1, 1), VoteError::EntryNotOwned),
        (choice(NOT_ON_THE_LIST, 1, 1), VoteError::EntryNotOwned),
        (choice(ALICE, 0, 0), VoteError::NoSuchQuestion),
        (choice(ALICE, 4, 0), VoteError::NoSuchQuestion),
        (choice(ALICE, 1, 2), VoteError::NoSuchOption),
    ] {
        let refused = poll.prove(&alice(), choice).unwrap_err();
        assert_eq!(refused, refusal, "{choice:?}");
    }
}

#[test]
fn a_vote_cannot_be_reused_by_the_chain_for_another_round() {
    let poll = Poll::new();
    let ballot = poll.ballot(&alice(), choice(ALICE, 1, 1));
    let smaller_list = voter_tree(&example_addresses()[..3]);
    let another_round = example_round(&smaller_list);
    assert_eq!(
        ballot.check(&another_round, &ea_pk(), verifying_key()),
        Err(BallotError::WrongRound)
    );
}

#[test]
fn keys_and_masks_are_not_printed() {
    let poll = Poll::new();
    let proven = poll.prove(&alice(), choice(ALICE, 1, 1)).unwrap();
    assert_eq!(format!("{proven:?}"), "ProvenBallot(hidden)");
    assert_eq!(
        format!("{:?}", proven.signing_request()),
        "SigningRequest(hidden)"
    );
}
