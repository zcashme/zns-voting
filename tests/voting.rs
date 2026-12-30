mod support;

use support::*;
use zns_voting::backend::pasta_curves::{group::ff::PrimeField, pallas};
use zns_voting::{
    ballot::{ballot_size, Ballot, BallotError},
    eligibility::owned_voters,
    poll::Round,
    vote::{ProvenBallot, VoteError},
    voter_list::VoterTree,
};

/// An answer to each of the example round's three questions, the second one skipped.
const ANSWERS: [Option<u32>; 3] = [Some(1), None, Some(2)];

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

    fn prove(
        &self,
        wallet: &Wallet,
        entry_number: u32,
        answers: &[Option<u32>],
    ) -> Result<ProvenBallot, VoteError> {
        ProvenBallot::prove(
            &wallet.viewing_key(),
            &owned_voters(&wallet.viewing_key(), &self.voter_tree),
            &self.round,
            &ea_pk(),
            entry_number,
            answers,
            proving_key(),
            system_rng(),
        )
    }

    fn ballot(&self, wallet: &Wallet, entry_number: u32, answers: &[Option<u32>]) -> Ballot {
        let proven = self.prove(wallet, entry_number, answers).unwrap();
        let signature = wallet.sign(&proven.signing_request());
        proven.into_ballot(signature).unwrap()
    }
}

fn nullifiers(ballot: &Ballot) -> Vec<[u8; 32]> {
    let nullifiers = ballot.votes.iter();
    nullifiers.map(|vote| vote.nullifier.to_repr()).collect()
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
        let ballot = poll.ballot(&wallet, entry_number, &ANSWERS);
        let sent = Ballot::from_bytes(&ballot.to_bytes()).unwrap();
        let counted = sent.check(&poll.round, &ea_pk(), verifying_key()).unwrap();
        let counted: Vec<_> = counted.iter().map(PrimeField::to_repr).collect();
        assert_eq!(counted, nullifiers(&ballot));
        let answers = sent.votes.iter();
        let answers: Vec<_> = answers
            .map(|vote| decrypted_option(&vote.ciphertexts))
            .collect();
        assert_eq!(answers, ANSWERS);
    }
}

#[test]
fn a_skipped_question_gets_a_vote_like_any_other() {
    let poll = Poll::new();
    let everything = poll.ballot(&alice(), ALICE, &[Some(0), Some(1), Some(2)]);
    let one_answer = poll.ballot(&alice(), ALICE, &[None, Some(1), None]);
    let nothing = poll.ballot(&alice(), ALICE, &[None; 3]);
    for ballot in [&everything, &one_answer, &nothing] {
        assert_eq!(ballot.votes.len(), 3);
        assert_eq!(ballot.to_bytes().len(), ballot_size(3));
        assert!(ballot.check(&poll.round, &ea_pk(), verifying_key()).is_ok());
    }
    assert_eq!(nullifiers(&everything), nullifiers(&one_answer));
    assert_eq!(nullifiers(&everything), nullifiers(&nothing));
}

#[test]
fn one_entry_has_one_nullifier_per_question() {
    let poll = Poll::new();
    let of = |entry_number, answers: &[Option<u32>]| {
        nullifiers(&poll.ballot(&alice(), entry_number, answers))
    };
    let alices = of(ALICE, &ANSWERS);
    assert_eq!(alices, of(ALICE, &[Some(0), Some(0), None]));
    assert_ne!(alices[0], alices[1]);
    assert_ne!(alices[1], alices[2]);
    let alices_second = of(ALICE2, &ANSWERS);
    for nullifier in &alices {
        assert!(!alices_second.contains(nullifier));
    }
}

#[test]
fn every_ballot_has_a_fresh_mask() {
    let poll = Poll::new();
    let proven = [ALICE, ALICE, ALICE2, CAROL]
        .map(|entry_number| poll.prove(&alice(), entry_number, &ANSWERS).unwrap());
    let randomizers: Vec<pallas::Scalar> = proven
        .iter()
        .map(|proven| proven.signing_request().randomizer)
        .collect();
    let keys = proven.map(|proven| {
        let signature = alice().sign(&proven.signing_request());
        proven.into_ballot(signature).unwrap().randomized_key
    });
    for later in 0..4 {
        assert!(!randomizers[..later].contains(&randomizers[later]));
        assert!(!keys[..later].contains(&keys[later]));
    }
}

#[test]
fn a_wrong_signature_is_caught_in_the_wallet() {
    let poll = Poll::new();
    let proven = poll.prove(&alice(), ALICE, &ANSWERS).unwrap();
    let another = poll.prove(&alice(), ALICE, &ANSWERS).unwrap();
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
    let proven = poll.prove(&alice(), ALICE, &ANSWERS).unwrap();
    let bytes = proven.to_bytes();
    assert_eq!(bytes.len(), ballot_size(3) + 32);
    let read = ProvenBallot::from_bytes(&bytes).unwrap();
    assert_eq!(read.to_bytes(), bytes);
    assert_eq!(read.nullifiers(), proven.nullifiers());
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
        ALICE,
        &ANSWERS,
        proving_key(),
        system_rng(),
    );
    assert_eq!(refusal.unwrap_err(), VoteError::ListDoesNotMatchRound);
}

#[test]
fn the_wallet_refuses_what_the_chain_would_refuse() {
    let poll = Poll::new();
    let refusals: [(u32, &[Option<u32>], VoteError); 7] = [
        (BOB, &ANSWERS, VoteError::EntryNotOwned),
        (NOT_ON_THE_LIST, &ANSWERS, VoteError::EntryNotOwned),
        (ALICE, &[], VoteError::WrongAnswerCount),
        (ALICE, &[Some(1), None], VoteError::WrongAnswerCount),
        (ALICE, &[None; 4], VoteError::WrongAnswerCount),
        (ALICE, &[Some(2), None, None], VoteError::NoSuchOption),
        (ALICE, &[None, None, Some(4)], VoteError::NoSuchOption),
    ];
    for (entry_number, answers, refusal) in refusals {
        let refused = poll.prove(&alice(), entry_number, answers).unwrap_err();
        assert_eq!(refused, refusal, "entry {entry_number}, {answers:?}");
    }
}

#[test]
fn a_ballot_cannot_be_reused_by_the_chain_for_another_round() {
    let poll = Poll::new();
    let ballot = poll.ballot(&alice(), ALICE, &ANSWERS);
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
    let proven = poll.prove(&alice(), ALICE, &ANSWERS).unwrap();
    assert_eq!(format!("{proven:?}"), "ProvenBallot(hidden)");
    assert_eq!(
        format!("{:?}", proven.signing_request()),
        "SigningRequest(hidden)"
    );
}
