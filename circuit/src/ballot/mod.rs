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

/// The bytes of one vote: its ciphertexts, its nullifier and its proof.
pub const VOTE_SIZE: usize = MAX_OPTIONS * CIPHERTEXT_SIZE + 32 + PROOF_SIZE;

/// The bytes of a ballot for a round with this many questions.
pub const fn ballot_size(question_count: usize) -> usize {
    32 + 32 + question_count * VOTE_SIZE + 64
}

/// One entry's answer to one question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    /// One for each option a question can have, the question's first option first: an encrypted
    /// 1 if the vote is for it, an encrypted 0 if not. A question with fewer options leaves the
    /// last ones uncounted. A vote for no option skips the question.
    pub ciphertexts: [Ciphertext; MAX_OPTIONS],
    pub nullifier: pallas::Base,
    /// Proven with the ballot's `randomized_key`.
    pub proof: NameVoteProof,
}

/// One entry's votes in a round: one for each question, the round's first question first.
///
/// Every vote is there, so nobody can tell which questions the entry skipped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ballot {
    pub round_id: pallas::Base,
    /// The one key every vote is proven with and the ballot is signed under.
    pub randomized_key: RandomizedKey,
    pub votes: Vec<Vote>,
    /// Under `randomized_key`, over [`message_to_sign`].
    pub signature: [u8; 64],
}

/// What a ballot's signature covers: the round, the key, and every vote's ciphertexts and
/// nullifier in order. Not the proofs.
pub fn message_to_sign(
    round_id: pallas::Base,
    randomized_key: &RandomizedKey,
    votes: &[Vote],
) -> [u8; 32] {
    let mut message = round_id.to_repr().to_vec();
    message.extend(randomized_key.to_bytes());
    for vote in votes {
        for ciphertext in &vote.ciphertexts {
            message.extend(ciphertext.to_bytes());
        }
        message.extend(vote.nullifier.to_repr());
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BallotError {
    WrongLength,
    NonCanonicalFieldElement,
    InvalidRandomizedKey,
    InvalidCiphertext,
    WrongRound,
    WrongVoteCount,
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
            Self::WrongRound => "the ballot is for another round",
            Self::WrongVoteCount => "the ballot does not have one vote for each question",
            Self::InvalidSignature => "the signature does not cover this ballot",
            Self::InvalidProof => "a proof does not prove its vote",
        })
    }
}

impl std::error::Error for BallotError {}
