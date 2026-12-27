mod support;

use support::{ballots::*, fixtures::*, rounds::*};
use zns_voting_circuit::backend::pasta_curves::pallas;
use zns_voting_circuit::{
    ballot::{Ballot, BallotBatch, BallotError, MAX_BATCH_VOTES, VOTE_SIZE},
    poll::Round,
};

struct Poll {
    voter_list: VoterList,
    round: Round,
}

impl Poll {
    fn new() -> Self {
        let voter_list = VoterList::example();
        let round = example_round(voter_list.root());
        Self { voter_list, round }
    }

    fn alices_vote(&self, question_number: u32, option_index: u32) -> UnsignedVote {
        prove_vote(
            &self.voter_list,
            &alice(),
            0,
            &self.round,
            question_number,
            option_index,
        )
    }

    /// Alice answers all three questions.
    fn alices_votes(&self) -> Vec<UnsignedVote> {
        vec![
            self.alices_vote(1, 1),
            self.alices_vote(2, 0),
            self.alices_vote(3, 3),
        ]
    }

    fn check(&self, batch: &BallotBatch) -> Result<Vec<pallas::Base>, BallotError> {
        batch.check(&self.round, verifying_key())
    }
}

fn nullifiers(votes: &[UnsignedVote]) -> Vec<pallas::Base> {
    votes.iter().map(|vote| vote.fields.nullifier).collect()
}

#[test]
fn an_honest_batch_counts_and_gives_its_nullifiers_in_order() {
    let poll = Poll::new();
    let votes = poll.alices_votes();
    let sent = BallotBatch::from_bytes(&batch(&poll.round, &votes).to_bytes()).unwrap();
    assert_eq!(poll.check(&sent), Ok(nullifiers(&votes)));
}

#[test]
fn a_batch_survives_being_written_and_read() {
    let poll = Poll::new();
    let batch = batch(&poll.round, &poll.alices_votes());
    let bytes = batch.to_bytes();
    assert_eq!(bytes.len(), 32 + 4 + 3 * VOTE_SIZE);
    assert_eq!(bytes[32..36], [3, 0, 0, 0]);
    assert_eq!(BallotBatch::from_bytes(&bytes).unwrap(), batch);
}

#[test]
fn two_names_can_answer_one_question_together() {
    let poll = Poll::new();
    let votes = [
        poll.alices_vote(1, 1),
        prove_vote(&poll.voter_list, &alice(), 1, &poll.round, 1, 0),
        prove_vote(&poll.voter_list, &bob(), 2, &poll.round, 1, 1),
    ];
    assert_eq!(
        poll.check(&batch(&poll.round, &votes)),
        Ok(nullifiers(&votes))
    );
}

#[test]
fn a_batch_of_one_is_a_ballot() {
    let poll = Poll::new();
    let vote = poll.alices_vote(1, 1);
    let batch = batch(&poll.round, core::slice::from_ref(&vote));
    let ballot = Ballot {
        round_id: batch.round_id(),
        vote: batch.votes()[0].clone(),
    };
    assert_eq!(poll.check(&batch), Ok(vec![vote.fields.nullifier]));
    assert_eq!(
        ballot.check(&poll.round, verifying_key()),
        Ok(vote.fields.nullifier)
    );
}

#[test]
fn a_vote_cannot_be_taken_out_of_a_batch() {
    let poll = Poll::new();
    let batch = batch(&poll.round, &poll.alices_votes());

    let alone = Ballot {
        round_id: batch.round_id(),
        vote: batch.votes()[0].clone(),
    };
    assert_eq!(
        alone.check(&poll.round, verifying_key()),
        Err(BallotError::InvalidSignature)
    );

    let two_of_three = batch.votes()[..2].to_vec();
    let smaller = BallotBatch::new(batch.round_id(), two_of_three).unwrap();
    assert_eq!(poll.check(&smaller), Err(BallotError::InvalidSignature));
}

#[test]
fn a_vote_cannot_be_added_to_a_batch_or_moved_within_it() {
    let poll = Poll::new();
    let votes = poll.alices_votes();
    let signed = sign_together(&poll.round, &votes[..2]);
    let third = votes[2].signed_alone(&poll.round);

    let with_one_added = [signed.as_slice(), &[third]].concat();
    let larger = BallotBatch::new(poll.round.id(), with_one_added).unwrap();
    assert_eq!(poll.check(&larger), Err(BallotError::InvalidSignature));

    let mut moved = sign_together(&poll.round, &votes);
    moved.swap(0, 2);
    let reordered = BallotBatch::new(poll.round.id(), moved).unwrap();
    assert_eq!(poll.check(&reordered), Err(BallotError::InvalidSignature));
}

#[test]
fn one_bad_vote_refuses_the_whole_batch() {
    let poll = Poll::new();
    let mut votes = poll.alices_votes();
    votes[1].fields.option_index = 3;
    assert_eq!(
        poll.check(&batch(&poll.round, &votes)),
        Err(BallotError::NoSuchOption)
    );

    let mut votes = poll.alices_votes();
    votes[2].proof = votes[0].proof.clone();
    assert_eq!(
        poll.check(&batch(&poll.round, &votes)),
        Err(BallotError::InvalidProof)
    );
}

#[test]
fn a_batch_for_another_round_is_refused() {
    let poll = Poll::new();
    let batch = batch(&poll.round, &poll.alices_votes());
    let mut later_setup = example_setup(poll.voter_list.root());
    later_setup.creation_height += 1;
    let later_round = Round::new(later_setup, example_questions()).unwrap();
    assert_eq!(
        batch.check(&later_round, verifying_key()),
        Err(BallotError::WrongRound)
    );
}

#[test]
fn a_batch_has_between_one_and_fifty_votes_with_different_nullifiers() {
    let poll = Poll::new();
    let round_id = poll.round.id();
    let votes = sign_together(&poll.round, &poll.alices_votes());
    assert_eq!(
        BallotBatch::new(round_id, vec![]).unwrap_err(),
        BallotError::EmptyBatch
    );

    let same_twice = vec![votes[0].clone(), votes[1].clone(), votes[0].clone()];
    assert_eq!(
        BallotBatch::new(round_id, same_twice).unwrap_err(),
        BallotError::RepeatedNullifier
    );

    let different_votes = |count: u64| -> Vec<_> {
        let numbered = (0..count).map(|number| {
            let mut vote = votes[0].clone();
            vote.fields.nullifier = pallas::Base::from(number);
            vote
        });
        numbered.collect()
    };
    let most = different_votes(MAX_BATCH_VOTES as u64);
    assert_eq!(BallotBatch::new(round_id, most).unwrap().votes().len(), 50);
    assert_eq!(
        BallotBatch::new(round_id, different_votes(MAX_BATCH_VOTES as u64 + 1)).unwrap_err(),
        BallotError::TooManyVotes
    );
}

#[test]
fn bytes_that_are_no_batch_are_refused() {
    let poll = Poll::new();
    let bytes = batch(&poll.round, &poll.alices_votes()).to_bytes();
    let with_count = |count: u32| {
        let mut bytes = bytes.clone();
        bytes[32..36].copy_from_slice(&count.to_le_bytes());
        BallotBatch::from_bytes(&bytes).unwrap_err()
    };
    for count in [0, 2, 4, u32::MAX] {
        assert_eq!(with_count(count), BallotError::WrongLength);
    }
    for length in [0, 35, 36, bytes.len() - 1] {
        assert_eq!(
            BallotBatch::from_bytes(&bytes[..length]).unwrap_err(),
            BallotError::WrongLength
        );
    }
    let no_votes = [&bytes[..32], &[0; 4]].concat();
    assert_eq!(
        BallotBatch::from_bytes(&no_votes).unwrap_err(),
        BallotError::EmptyBatch
    );

    let mut same_twice = bytes[..36 + 2 * VOTE_SIZE].to_vec();
    same_twice[32] = 2;
    let (first, second) = same_twice[36..].split_at_mut(VOTE_SIZE);
    second.copy_from_slice(first);
    assert_eq!(
        BallotBatch::from_bytes(&same_twice).unwrap_err(),
        BallotError::RepeatedNullifier
    );
}
