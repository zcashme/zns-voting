use crate::backend::pasta_curves::{group::ff::PrimeField, pallas};

use super::{ballot_size, Ballot, BallotError, Vote, VOTE_SIZE};
use crate::{
    elgamal::Ciphertext,
    name_vote::{NameVoteProof, RandomizedKey, StatementError, PROOF_SIZE},
    poll::{MAX_OPTIONS, MAX_QUESTIONS},
};

impl Ballot {
    /// The round ID, the randomized key, every vote, then the signature. The number of votes is
    /// not written: the length says it.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.round_id.to_repr().to_vec();
        bytes.extend(self.randomized_key.to_bytes());
        for vote in &self.votes {
            for ciphertext in &vote.ciphertexts {
                bytes.extend(ciphertext.to_bytes());
            }
            bytes.extend(vote.nullifier.to_repr());
            bytes.extend(vote.proof.as_bytes());
        }
        bytes.extend(self.signature);
        bytes
    }

    /// Refuses every byte string but the one [`Self::to_bytes`] gives.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BallotError> {
        let vote_count = vote_count(bytes.len()).ok_or(BallotError::WrongLength)?;
        let mut unread = bytes;
        let round_id = read_field_element(&mut unread)?;
        let randomized_key =
            RandomizedKey::from_bytes(read_array(&mut unread)?).map_err(|error| match error {
                StatementError::NonCanonicalFieldElement => BallotError::NonCanonicalFieldElement,
                _ => BallotError::InvalidRandomizedKey,
            })?;
        let mut votes = Vec::with_capacity(vote_count);
        for _ in 0..vote_count {
            votes.push(read_vote(&mut unread)?);
        }
        let signature = read_array(&mut unread)?;
        debug_assert!(unread.is_empty());
        Ok(Self {
            round_id,
            randomized_key,
            votes,
            signature,
        })
    }
}

/// How many votes a ballot of this length holds. A round has 1 to [`MAX_QUESTIONS`] questions.
fn vote_count(length: usize) -> Option<usize> {
    let votes_length = length.checked_sub(ballot_size(0))?;
    let vote_count = votes_length / VOTE_SIZE;
    let is_whole = votes_length % VOTE_SIZE == 0;
    (is_whole && (1..=MAX_QUESTIONS).contains(&vote_count)).then_some(vote_count)
}

fn read_vote(unread: &mut &[u8]) -> Result<Vote, BallotError> {
    let mut ciphertexts = Vec::with_capacity(MAX_OPTIONS);
    for _ in 0..MAX_OPTIONS {
        let ciphertext = Ciphertext::from_bytes(&read_array(unread)?);
        ciphertexts.push(ciphertext.map_err(|_| BallotError::InvalidCiphertext)?);
    }
    let nullifier = read_field_element(unread)?;
    let proof: [u8; PROOF_SIZE] = read_array(unread)?;
    Ok(Vote {
        ciphertexts: ciphertexts
            .try_into()
            .expect("one ciphertext was read for each option"),
        nullifier,
        proof: NameVoteProof::try_from(proof.as_slice()).expect("the proof's size was read"),
    })
}

fn read_array<const SIZE: usize>(unread: &mut &[u8]) -> Result<[u8; SIZE], BallotError> {
    let (array, rest) = unread
        .split_first_chunk::<SIZE>()
        .ok_or(BallotError::WrongLength)?;
    *unread = rest;
    Ok(*array)
}

fn read_field_element(unread: &mut &[u8]) -> Result<pallas::Base, BallotError> {
    Option::from(pallas::Base::from_repr(read_array(unread)?))
        .ok_or(BallotError::NonCanonicalFieldElement)
}
