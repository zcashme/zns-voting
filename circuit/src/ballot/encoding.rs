use crate::backend::pasta_curves::{group::ff::PrimeField, pallas};

use super::{Ballot, BallotBatch, BallotError, Vote, VoteFields, BALLOT_SIZE, VOTE_SIZE};
use crate::name_vote::{NameVoteProof, RandomizedKey, StatementError, PROOF_SIZE};

impl Ballot {
    pub fn to_bytes(&self) -> [u8; BALLOT_SIZE] {
        let mut bytes = self.round_id.to_repr().to_vec();
        write_vote(&mut bytes, &self.vote);
        bytes.try_into().expect("a ballot has one size")
    }

    /// Refuses every byte string but the one [`Self::to_bytes`] gives.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BallotError> {
        let mut unread = bytes;
        let ballot = Self {
            round_id: read_field_element(&mut unread)?,
            vote: read_vote(&mut unread)?,
        };
        finish(unread)?;
        Ok(ballot)
    }
}

impl BallotBatch {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.round_id.to_repr().to_vec();
        let vote_count = u32::try_from(self.votes.len()).expect("a batch has at most 50 votes");
        bytes.extend(vote_count.to_le_bytes());
        for vote in &self.votes {
            write_vote(&mut bytes, vote);
        }
        bytes
    }

    /// Refuses every byte string but the one [`Self::to_bytes`] gives.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BallotError> {
        let mut unread = bytes;
        let round_id = read_field_element(&mut unread)?;
        let vote_count = read_number(&mut unread)? as usize;
        if unread.len() != vote_count.saturating_mul(VOTE_SIZE) {
            return Err(BallotError::WrongLength);
        }
        let mut votes = Vec::new();
        while !unread.is_empty() {
            votes.push(read_vote(&mut unread)?);
        }
        Self::new(round_id, votes)
    }
}

fn write_vote(bytes: &mut Vec<u8>, vote: &Vote) {
    bytes.extend(vote.fields.question_number.to_le_bytes());
    bytes.extend(vote.fields.option_index.to_le_bytes());
    bytes.extend(vote.fields.nullifier.to_repr());
    bytes.extend(vote.fields.randomized_key.to_bytes());
    bytes.extend(vote.proof.as_bytes());
    bytes.extend(vote.signature);
}

fn read_vote(unread: &mut &[u8]) -> Result<Vote, BallotError> {
    let fields = VoteFields {
        question_number: read_number(unread)?,
        option_index: read_number(unread)?,
        nullifier: read_field_element(unread)?,
        randomized_key: RandomizedKey::from_bytes(read_array(unread)?).map_err(
            |error| match error {
                StatementError::NonCanonicalFieldElement => BallotError::NonCanonicalFieldElement,
                _ => BallotError::InvalidRandomizedKey,
            },
        )?,
    };
    let proof: [u8; PROOF_SIZE] = read_array(unread)?;
    Ok(Vote {
        fields,
        proof: NameVoteProof::try_from(proof.as_slice()).expect("the proof's size was read"),
        signature: read_array(unread)?,
    })
}

fn read_array<const SIZE: usize>(unread: &mut &[u8]) -> Result<[u8; SIZE], BallotError> {
    let (array, rest) = unread
        .split_first_chunk::<SIZE>()
        .ok_or(BallotError::WrongLength)?;
    *unread = rest;
    Ok(*array)
}

fn read_number(unread: &mut &[u8]) -> Result<u32, BallotError> {
    read_array(unread).map(u32::from_le_bytes)
}

fn read_field_element(unread: &mut &[u8]) -> Result<pallas::Base, BallotError> {
    Option::from(pallas::Base::from_repr(read_array(unread)?))
        .ok_or(BallotError::NonCanonicalFieldElement)
}

fn finish(unread: &[u8]) -> Result<(), BallotError> {
    if unread.is_empty() {
        Ok(())
    } else {
        Err(BallotError::WrongLength)
    }
}
