mod check;
mod encoding;

use std::fmt;

use crate::backend::pasta_curves::{group::ff::PrimeField, pallas};

use crate::{
    hashes::BALLOT_SIGNATURE_LABEL,
    name_vote::{NameVoteProof, RandomizedKey, PROOF_SIZE},
    poll::MAX_QUESTIONS,
};

pub const VOTE_SIZE: usize = 4 + 4 + 32 + 32 + PROOF_SIZE + 64;
pub const BALLOT_SIZE: usize = 32 + VOTE_SIZE;
pub const MAX_BATCH_VOTES: usize = MAX_QUESTIONS;

/// What a vote does, and what its signature covers together with the round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteFields {
    /// Question number 1 is the round's first.
    pub question_number: u32,
    /// Option 0 is the question's first.
    pub option_index: u32,
    pub nullifier: pallas::Base,
    pub randomized_key: RandomizedKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub fields: VoteFields,
    pub proof: NameVoteProof,
    /// Under `fields.randomized_key`, over [`message_to_sign`].
    pub signature: [u8; 64],
}

/// One vote on one question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ballot {
    pub round_id: pallas::Base,
    pub vote: Vote,
}

/// Several votes in one round, sent together. Each is signed over all of them, so none can be
/// taken out, added or moved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BallotBatch {
    round_id: pallas::Base,
    votes: Vec<Vote>,
}

impl BallotBatch {
    pub fn new(round_id: pallas::Base, votes: Vec<Vote>) -> Result<Self, BallotError> {
        if votes.is_empty() {
            return Err(BallotError::EmptyBatch);
        }
        if votes.len() > MAX_BATCH_VOTES {
            return Err(BallotError::TooManyVotes);
        }
        let mut nullifiers: Vec<_> = votes.iter().map(|vote| vote.fields.nullifier).collect();
        nullifiers.sort_unstable_by_key(|nullifier| nullifier.to_repr());
        if nullifiers.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(BallotError::RepeatedNullifier);
        }
        Ok(Self { round_id, votes })
    }

    pub fn round_id(&self) -> pallas::Base {
        self.round_id
    }

    pub fn votes(&self) -> &[Vote] {
        &self.votes
    }
}

/// What every vote sent together signs. A ballot is one vote sent alone.
pub fn message_to_sign(round_id: pallas::Base, votes: &[VoteFields]) -> [u8; 32] {
    let mut message = round_id.to_repr().to_vec();
    message.extend(vote_count(votes.len()).to_le_bytes());
    for (index, vote) in votes.iter().enumerate() {
        message.extend(vote_count(index).to_le_bytes());
        message.extend(vote.question_number.to_le_bytes());
        message.extend(vote.option_index.to_le_bytes());
        message.extend(vote.nullifier.to_repr());
        message.extend(vote.randomized_key.to_bytes());
    }
    let digest = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(BALLOT_SIGNATURE_LABEL)
        .hash(&message);
    digest
        .as_bytes()
        .try_into()
        .expect("32 bytes were asked for")
}

fn vote_count(count: usize) -> u32 {
    u32::try_from(count).expect("no message holds four billion votes")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BallotError {
    WrongLength,
    NonCanonicalFieldElement,
    InvalidRandomizedKey,
    EmptyBatch,
    TooManyVotes,
    RepeatedNullifier,
    WrongRound,
    NoSuchQuestion,
    NoSuchOption,
    InvalidSignature,
    InvalidProof,
}

impl fmt::Display for BallotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::WrongLength => "the bytes have the wrong length",
            Self::NonCanonicalFieldElement => "a field element is not in standard form",
            Self::InvalidRandomizedKey => "the randomized key is not a valid key",
            Self::EmptyBatch => "the batch has no votes",
            Self::TooManyVotes => "the batch has too many votes",
            Self::RepeatedNullifier => "two votes in the batch have the same nullifier",
            Self::WrongRound => "the vote is for another round",
            Self::NoSuchQuestion => "the round has no question with that number",
            Self::NoSuchOption => "the question has no option with that number",
            Self::InvalidSignature => "the signature does not cover this vote",
            Self::InvalidProof => "the proof does not prove this vote",
        })
    }
}

impl std::error::Error for BallotError {}
