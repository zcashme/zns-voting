use crate::backend::orchard::primitives::redpallas::{Signature, SpendAuth};
use crate::backend::pasta_curves::pallas;

use super::{message_to_sign, Ballot, BallotBatch, BallotError, Vote, VoteFields};
use crate::{
    name_vote::{NameVoteStatement, NameVoteVerifyingKey},
    poll::{AnswerError, Round},
};

impl Ballot {
    /// Whether this vote counts in `round`, as long as its nullifier is new there.
    ///
    /// Returns the nullifier. The caller refuses the ballot if the round has seen it before.
    pub fn check(
        &self,
        round: &Round,
        verifying_key: &NameVoteVerifyingKey,
    ) -> Result<pallas::Base, BallotError> {
        let votes = core::slice::from_ref(&self.vote);
        let nullifiers = check_votes(self.round_id, votes, round, verifying_key)?;
        Ok(nullifiers[0])
    }
}

impl BallotBatch {
    /// Whether every vote counts in `round`, as long as their nullifiers are new there.
    ///
    /// Returns the nullifiers in the votes' order. The caller refuses the whole batch if the
    /// round has seen any of them before.
    pub fn check(
        &self,
        round: &Round,
        verifying_key: &NameVoteVerifyingKey,
    ) -> Result<Vec<pallas::Base>, BallotError> {
        check_votes(self.round_id, &self.votes, round, verifying_key)
    }
}

fn check_votes(
    round_id: pallas::Base,
    votes: &[Vote],
    round: &Round,
    verifying_key: &NameVoteVerifyingKey,
) -> Result<Vec<pallas::Base>, BallotError> {
    if round_id != round.id() {
        return Err(BallotError::WrongRound);
    }
    let signed_fields: Vec<VoteFields> = votes.iter().map(|vote| vote.fields.clone()).collect();
    let message = message_to_sign(round_id, &signed_fields);
    for vote in votes {
        check_vote(vote, &message, round, verifying_key)?;
    }
    Ok(votes.iter().map(|vote| vote.fields.nullifier).collect())
}

fn check_vote(
    vote: &Vote,
    message: &[u8; 32],
    round: &Round,
    verifying_key: &NameVoteVerifyingKey,
) -> Result<(), BallotError> {
    let fields = &vote.fields;
    round
        .check_answer(fields.question_number, fields.option_index)
        .map_err(answer_error)?;
    let poll_id = round
        .poll_id(fields.question_number)
        .map_err(answer_error)?;

    let signature = Signature::<SpendAuth>::from(vote.signature);
    fields
        .randomized_key
        .as_verification_key()
        .verify(message, &signature)
        .map_err(|_| BallotError::InvalidSignature)?;

    let statement = NameVoteStatement {
        voter_list_root: round.setup().voter_list_root,
        poll_id,
        nullifier: fields.nullifier,
        randomized_key: fields.randomized_key.clone(),
    };
    verifying_key
        .verify(&statement, &vote.proof)
        .map_err(|_| BallotError::InvalidProof)
}

fn answer_error(error: AnswerError) -> BallotError {
    match error {
        AnswerError::NoSuchQuestion => BallotError::NoSuchQuestion,
        AnswerError::NoSuchOption => BallotError::NoSuchOption,
    }
}
