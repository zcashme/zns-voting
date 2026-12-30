mod check;
mod encoding;

use std::fmt;

use crate::backend::pasta_curves::{group::ff::PrimeField, pallas};

use crate::{
    elgamal::{Ciphertext, CIPHERTEXT_SIZE},
    hashes::BALLOT_SIGNATURE_LABEL,
    name_vote::{NameVoteProof, RandomizedKey, PROOF_SIZE},
    poll::MAX_OPTIONS,
};

pub const BALLOT_SIZE: usize = 32 + 4 + MAX_OPTIONS * CIPHERTEXT_SIZE + 32 + 32 + PROOF_SIZE + 64;

/// What a vote does, and what its signature covers together with the round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteFields {
    /// Question number 1 is the round's first.
    pub question_number: u32,
    /// One for each option a question can have, the question's first option first: an encrypted
    /// 1 if the vote is for it, an encrypted 0 if not. A question with fewer options leaves the
    /// last ones uncounted.
    pub ciphertexts: [Ciphertext; MAX_OPTIONS],
    pub nullifier: pallas::Base,
    pub randomized_key: RandomizedKey,
}

/// One vote on one question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ballot {
    pub round_id: pallas::Base,
    pub fields: VoteFields,
    pub proof: NameVoteProof,
    /// Under `fields.randomized_key`, over [`message_to_sign`].
    pub signature: [u8; 64],
}

/// What a ballot's signature covers: the round and the vote, but not the proof.
pub fn message_to_sign(round_id: pallas::Base, vote: &VoteFields) -> [u8; 32] {
    let mut message = round_id.to_repr().to_vec();
    message.extend(vote.question_number.to_le_bytes());
    for ciphertext in &vote.ciphertexts {
        message.extend(ciphertext.to_bytes());
    }
    message.extend(vote.nullifier.to_repr());
    message.extend(vote.randomized_key.to_bytes());
    let digest = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(BALLOT_SIGNATURE_LABEL)
        .hash(&message);
    digest
        .as_bytes()
        .try_into()
        .expect("32 bytes were asked for")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BallotError {
    WrongLength,
    NonCanonicalFieldElement,
    InvalidRandomizedKey,
    InvalidCiphertext,
    WrongRound,
    NoSuchQuestion,
    InvalidSignature,
    InvalidProof,
}

impl fmt::Display for BallotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::WrongLength => "the bytes have the wrong length",
            Self::NonCanonicalFieldElement => "a field element is not in standard form",
            Self::InvalidRandomizedKey => "the randomized key is not a valid key",
            Self::InvalidCiphertext => "a ciphertext is not two points other than the identity",
            Self::WrongRound => "the vote is for another round",
            Self::NoSuchQuestion => "the round has no question with that number",
            Self::InvalidSignature => "the signature does not cover this vote",
            Self::InvalidProof => "the proof does not prove this vote",
        })
    }
}

impl std::error::Error for BallotError {}
