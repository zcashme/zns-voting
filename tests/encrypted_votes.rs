mod support;

use support::{rounds::*, *};
use zns_voting::backend::pasta_curves::{group::ff::Field, pallas};
use zns_voting::{
    ballot::{message_to_sign, Ballot, Vote},
    elgamal::EaPk,
    eligibility::owned_voters,
    vote::{ProvenBallot, SigningRequest},
    voting_server::{Refusal, Submission, VotingServer},
};
use zns_voting_circuit::name_vote::{HiddenVote, NameVoteWitness};

fn no_votes() -> Vec<Vec<u64>> {
    vec![vec![0; 2], vec![0; 3], vec![0; 4]]
}

/// Alice's ballot as the wallet makes it, encrypted to `ea_pk`.
fn alices_ballot(poll: &Poll, ea_pk: &EaPk, answers: &[Option<u32>]) -> Ballot {
    let voters = owned_voters(&alice().viewing_key(), &example_voter_tree());
    let proven = ProvenBallot::prove(
        &alice().viewing_key(),
        &voters,
        &poll.round,
        ea_pk,
        ALICE,
        answers,
        proving_key(),
        system_rng(),
    )
    .unwrap();
    let signature = alice().sign(&proven.signing_request());
    proven.into_ballot(signature).unwrap()
}

/// A ballot made by hand, to give the server what the wallet refuses to make. Each vote is for
/// the option given, whether its question has that option or not.
fn hand_made_ballot(poll: &Poll, options: &[Option<u32>]) -> (Ballot, pallas::Scalar) {
    let voters = owned_voters(&alice().viewing_key(), &example_voter_tree());
    let voter = &voters[0];
    assert_eq!(voter.entry_number(), ALICE);
    let randomizer = pallas::Scalar::random(&mut system_rng());
    let mut randomized_key = None;
    let mut votes = Vec::new();
    for (question_number, option) in (1..).zip(options) {
        let vote = HiddenVote::new(poll.server.ea_pk(), *option, system_rng()).unwrap();
        let witness = NameVoteWitness::new(
            alice().viewing_key(),
            voter.address,
            voter.path.clone(),
            randomizer,
            vote,
        )
        .unwrap();
        let poll_id = poll.round.poll_id(question_number).unwrap();
        let (statement, proof) = proving_key()
            .prove(&witness, poll_id, system_rng())
            .unwrap();
        votes.push(Vote {
            ciphertexts: statement.ciphertexts,
            nullifier: statement.nullifier,
            proof,
        });
        randomized_key = Some(statement.randomized_key);
    }
    let ballot = Ballot {
        round_id: poll.round.id(),
        randomized_key: randomized_key.unwrap(),
        votes,
        signature: [0; 64],
    };
    (signed(ballot, randomizer), randomizer)
}

fn signed(mut ballot: Ballot, randomizer: pallas::Scalar) -> Ballot {
    let request = SigningRequest {
        message: message_to_sign(ballot.round_id, &ballot.randomized_key, &ballot.votes),
        randomizer,
    };
    ballot.signature = alice().sign(&request);
    ballot
}

fn submit(poll: &Poll, ballot: &Ballot) -> Submission {
    block_on(poll.server.submit_ballot(&ballot.to_bytes())).unwrap()
}

#[test]
fn the_server_counts_without_reading_a_ballot() {
    let poll = Poll::new();
    let ballot = alices_ballot(&poll, &poll.server.ea_pk(), &[Some(0), None, Some(2)]);
    assert_eq!(submit(&poll, &ballot), Submission::Counted);
    assert_eq!(
        poll.server.totals(),
        [vec![1, 0], vec![0; 3], vec![0, 0, 1, 0]]
    );
    // Nothing in the ballot says which options, or that a question was skipped: the test's own
    // key opens none of it.
    for vote in &ballot.votes {
        let opened = std::panic::catch_unwind(|| decrypted_option(&vote.ciphertexts));
        assert!(opened.is_err());
    }
}

#[test]
fn a_ballot_encrypted_to_another_key_is_refused() {
    let poll = Poll::new();
    let ballot = alices_ballot(&poll, &ea_pk(), &[Some(1), Some(2), None]);
    let answers = ballot.votes.iter();
    let answers: Vec<_> = answers
        .map(|vote| decrypted_option(&vote.ciphertexts))
        .collect();
    assert_eq!(answers, [Some(1), Some(2), None]);
    assert_eq!(
        submit(&poll, &ballot),
        Submission::Refused(Refusal::Invalid)
    );
    assert_eq!(poll.server.totals(), no_votes());
}

/// A vote always has eight ciphertexts, so the proof of a vote for the sixth option of a question
/// that has two is valid. The server leaves the ciphertexts of such options out.
#[test]
fn a_vote_for_an_option_the_question_lacks_counts_for_nothing() {
    let poll = Poll::new();
    let (ballot, _) = hand_made_ballot(&poll, &[Some(5), Some(7), Some(1)]);
    assert_eq!(submit(&poll, &ballot), Submission::Counted);
    assert_eq!(
        poll.server.totals(),
        [vec![0; 2], vec![0; 3], vec![0, 1, 0, 0]]
    );

    // It used up the entry's vote on every question all the same.
    let honest = alices_ballot(&poll, &poll.server.ea_pk(), &[Some(1), Some(1), Some(1)]);
    assert_eq!(
        submit(&poll, &honest),
        Submission::Refused(Refusal::NullifierUsed)
    );
    assert_eq!(
        poll.server.totals(),
        [vec![0; 2], vec![0; 3], vec![0, 1, 0, 0]]
    );
}

/// The server counts every vote of a ballot or none. A ballot that leaves a question out, has a
/// vote twice or has its votes in another order adds nothing and spends nothing.
#[test]
fn a_ballot_that_is_not_one_vote_for_each_question_counts_for_nothing() {
    let poll = Poll::new();
    let (whole, randomizer) = hand_made_ballot(&poll, &[Some(0), Some(1), Some(2)]);
    let changes: [fn(&mut Ballot); 4] = [
        |ballot| {
            ballot.votes.pop();
        },
        |ballot| {
            ballot.votes.remove(0);
        },
        |ballot| ballot.votes.push(ballot.votes[0].clone()),
        |ballot| ballot.votes.swap(1, 2),
    ];
    for change in changes {
        let mut ballot = whole.clone();
        change(&mut ballot);
        assert_eq!(
            submit(&poll, &signed(ballot, randomizer)),
            Submission::Refused(Refusal::Invalid)
        );
        assert_eq!(poll.server.totals(), no_votes());
    }
    assert_eq!(submit(&poll, &whole), Submission::Counted);
    assert_eq!(
        poll.server.totals(),
        [vec![1, 0], vec![0, 1, 0], vec![0, 0, 1, 0]]
    );
}

#[test]
fn two_ballots_for_the_same_answers_share_no_ciphertext() {
    let poll = Poll::new();
    let key = poll.server.ea_pk();
    let answers = [Some(1), None, Some(3)];
    let first = alices_ballot(&poll, &key, &answers);
    let second = alices_ballot(&poll, &key, &answers);
    let mut points = Vec::new();
    for vote in first.votes.iter().chain(&second.votes) {
        for ciphertext in &vote.ciphertexts {
            points.push(ciphertext.to_bytes()[..32].to_vec());
            points.push(ciphertext.to_bytes()[32..].to_vec());
        }
    }
    points.sort_unstable();
    points.dedup();
    assert_eq!(points.len(), 96);
    assert_ne!(first.randomized_key, second.randomized_key);
}
