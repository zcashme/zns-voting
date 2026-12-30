mod support;

use support::{rounds::*, *};
use zns_voting::backend::pasta_curves::{group::ff::Field, pallas};
use zns_voting::{
    ballot::{message_to_sign, Ballot, VoteFields},
    eligibility::owned_voters,
    vote::{Choice, ProvenBallot, SigningRequest},
    voting_server::{Refusal, Submission, VotingServer},
};
use zns_voting_circuit::name_vote::{HiddenVote, NameVoteWitness};

fn no_votes() -> Vec<Vec<u64>> {
    vec![vec![0; 2], vec![0; 3], vec![0; 4]]
}

fn alices_choice(question_number: u32, option_index: u32) -> Choice {
    Choice {
        entry_number: ALICE,
        question_number,
        option_index,
    }
}

/// Alice's ballot as the wallet makes it, encrypted to `ea_pk`.
fn alices_ballot(poll: &Poll, ea_pk: &zns_voting::elgamal::EaPk, choice: Choice) -> Ballot {
    let voters = owned_voters(&alice().viewing_key(), &example_voter_tree());
    let proven = ProvenBallot::prove(
        &alice().viewing_key(),
        &voters,
        &poll.round,
        ea_pk,
        choice,
        proving_key(),
        system_rng(),
    )
    .unwrap();
    let signature = alice().sign(&proven.signing_request());
    proven.into_ballot(signature).unwrap()
}

fn submit(poll: &Poll, ballot: &Ballot) -> Submission {
    block_on(poll.server.submit_ballot(&ballot.to_bytes())).unwrap()
}

#[test]
fn the_server_counts_without_reading_a_ballot() {
    let poll = Poll::new();
    let ballot = alices_ballot(&poll, &poll.server.ea_pk(), alices_choice(3, 2));
    assert_eq!(submit(&poll, &ballot), Submission::Counted);
    assert_eq!(
        poll.server.totals(),
        [vec![0; 2], vec![0; 3], vec![0, 0, 1, 0]]
    );
    // Nothing in the ballot says option 2: the test's own key opens none of it.
    let opened = std::panic::catch_unwind(|| decrypted_option(&ballot.fields.ciphertexts));
    assert!(opened.is_err());
}

#[test]
fn a_ballot_encrypted_to_another_key_is_refused() {
    let poll = Poll::new();
    let ballot = alices_ballot(&poll, &ea_pk(), alices_choice(1, 1));
    assert_eq!(decrypted_option(&ballot.fields.ciphertexts), Some(1));
    assert_eq!(
        submit(&poll, &ballot),
        Submission::Refused(Refusal::Invalid)
    );
    assert_eq!(poll.server.totals(), no_votes());
}

/// The wallet refuses to make this ballot, so it is made by hand: a vote for the sixth option of
/// a question that has two. The proof is valid, because a vote always has eight ciphertexts.
#[test]
fn a_vote_for_an_option_the_question_lacks_counts_for_nothing() {
    let poll = Poll::new();
    let voters = owned_voters(&alice().viewing_key(), &example_voter_tree());
    let voter = &voters[0];
    assert_eq!(voter.entry_number(), ALICE);
    let randomizer = pallas::Scalar::random(&mut system_rng());
    let vote = HiddenVote::new(poll.server.ea_pk(), Some(5), system_rng()).unwrap();
    let witness = NameVoteWitness::new(
        alice().viewing_key(),
        voter.address,
        voter.path.clone(),
        randomizer,
        vote,
    )
    .unwrap();
    let poll_id = poll.round.poll_id(1).unwrap();
    let (statement, proof) = proving_key()
        .prove(&witness, poll_id, system_rng())
        .unwrap();
    let fields = VoteFields {
        question_number: 1,
        ciphertexts: statement.ciphertexts,
        nullifier: statement.nullifier,
        randomized_key: statement.randomized_key,
    };
    let request = SigningRequest {
        message: message_to_sign(poll.round.id(), &fields),
        randomizer,
    };
    let ballot = Ballot {
        round_id: poll.round.id(),
        fields,
        proof,
        signature: alice().sign(&request),
    };

    assert_eq!(submit(&poll, &ballot), Submission::Counted);
    assert_eq!(poll.server.totals(), no_votes());

    // It used up the entry's vote on the question all the same.
    let honest = alices_ballot(&poll, &poll.server.ea_pk(), alices_choice(1, 1));
    assert_eq!(
        submit(&poll, &honest),
        Submission::Refused(Refusal::NullifierUsed)
    );
    assert_eq!(poll.server.totals(), no_votes());
}

#[test]
fn two_ballots_for_one_answer_share_no_ciphertext() {
    let poll = Poll::new();
    let key = poll.server.ea_pk();
    let first = alices_ballot(&poll, &key, alices_choice(1, 1));
    let second = alices_ballot(&poll, &key, alices_choice(1, 1));
    let mut points = Vec::new();
    for ciphertext in first
        .fields
        .ciphertexts
        .iter()
        .chain(&second.fields.ciphertexts)
    {
        points.push(ciphertext.to_bytes()[..32].to_vec());
        points.push(ciphertext.to_bytes()[32..].to_vec());
    }
    points.sort_unstable();
    points.dedup();
    assert_eq!(points.len(), 32);
}
