use std::fmt;

use crate::backend::orchard::{
    keys::FullViewingKey,
    primitives::redpallas::{Signature, SpendAuth},
};
use crate::backend::pasta_curves::group::ff::PrimeField;
use crate::backend::pasta_curves::{group::ff::Field, pallas};
use rand::CryptoRng;

use crate::eligibility::OwnedVoter;
use zns_voting_circuit::{
    ballot::{message_to_sign, Ballot, Vote},
    elgamal::EaPk,
    name_vote::{HiddenVote, NameVoteProvingKey, NameVoteWitness, RandomizedKey},
    poll::Round,
};

/// What the wallet signs for one ballot, outside this crate.
///
/// The signing key is the wallet's spend authorizing key randomized by `randomizer`. Whoever
/// sees `randomizer` can tell which entry voted.
#[derive(Clone)]
pub struct SigningRequest {
    pub message: [u8; 32],
    pub randomizer: pallas::Scalar,
}

/// A ballot that is proven and waits for its signature: one entry's vote on every question.
#[derive(Clone)]
pub struct ProvenBallot {
    round_id: pallas::Base,
    randomized_key: RandomizedKey,
    votes: Vec<Vote>,
    randomizer: pallas::Scalar,
}

impl ProvenBallot {
    /// Needs no spending key.
    ///
    /// `owned_voters` come from the list the wallet built itself. Voting is refused if the round
    /// was made for another list.
    ///
    /// `answers` has one entry for each question, the round's first question first: the option
    /// the entry votes for, counted from 0, or nothing to skip the question. A skipped question
    /// gets a vote too, so that nobody can tell which ones were skipped.
    ///
    /// Every answer is encrypted to `ea_pk`, the round's key. The randomness that hides it is not
    /// kept. Every vote is proven with one randomized key, which the ballot is signed under.
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        viewing_key: &FullViewingKey,
        owned_voters: &[OwnedVoter],
        round: &Round,
        ea_pk: &EaPk,
        entry_number: u32,
        answers: &[Option<u32>],
        proving_key: &NameVoteProvingKey,
        mut rng: impl CryptoRng,
    ) -> Result<Self, VoteError> {
        let round_root = round.setup().voter_list_root;
        let is_on_another_list = |voter: &OwnedVoter| voter.voter_list_root() != round_root;
        if owned_voters.iter().any(is_on_another_list) {
            return Err(VoteError::ListDoesNotMatchRound);
        }
        if answers.len() != round.questions().len() {
            return Err(VoteError::WrongAnswerCount);
        }
        for (question_number, answer) in (1..).zip(answers) {
            if let Some(option_index) = answer {
                round
                    .check_answer(question_number, *option_index)
                    .map_err(|_| VoteError::NoSuchOption)?;
            }
        }

        let is_chosen = |voter: &&OwnedVoter| voter.entry_number() == entry_number;
        let voter = owned_voters.iter().find(is_chosen);
        let voter = voter.ok_or(VoteError::EntryNotOwned)?;
        let randomizer = pallas::Scalar::random(&mut rng);
        let mut randomized_key = None;
        let mut votes = Vec::with_capacity(answers.len());
        for (question_number, answer) in (1..).zip(answers) {
            let vote =
                HiddenVote::new(*ea_pk, *answer, &mut rng).map_err(|_| VoteError::NoSuchOption)?;
            let witness = NameVoteWitness::new(
                viewing_key.clone(),
                voter.address,
                voter.path.clone(),
                randomizer,
                vote,
            )
            .map_err(|_| VoteError::EntryNotOwned)?;
            let poll_id = round
                .poll_id(question_number)
                .expect("there is an answer for each question and no more");
            let (statement, proof) = proving_key
                .prove(&witness, poll_id, &mut rng)
                .map_err(|_| VoteError::ProvingFailed)?;
            votes.push(Vote {
                ciphertexts: statement.ciphertexts,
                nullifier: statement.nullifier,
                proof,
            });
            randomized_key = Some(statement.randomized_key);
        }
        Ok(Self {
            round_id: round.id(),
            randomized_key: randomized_key.expect("a round has a question"),
            votes,
            randomizer,
        })
    }

    fn unsigned_ballot(&self) -> Ballot {
        Ballot {
            round_id: self.round_id,
            randomized_key: self.randomized_key.clone(),
            votes: self.votes.clone(),
            signature: [0; 64],
        }
    }

    /// For the wallet's own storage, between proving and signing: the ballot with an empty
    /// signature, then the randomizer of its signing key.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.unsigned_ballot().to_bytes();
        bytes.extend(self.randomizer.to_repr());
        bytes
    }

    /// Reads what [`Self::to_bytes`] wrote.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (unsigned, randomizer) = bytes.split_last_chunk::<32>()?;
        let Ballot {
            round_id,
            randomized_key,
            votes,
            signature,
        } = Ballot::from_bytes(unsigned).ok()?;
        Some(Self {
            round_id,
            randomized_key,
            votes,
            randomizer: Option::from(pallas::Scalar::from_repr(*randomizer))
                .filter(|_| signature == [0; 64])?,
        })
    }

    /// One for each question, the round's first question first.
    pub fn nullifiers(&self) -> Vec<pallas::Base> {
        self.votes.iter().map(|vote| vote.nullifier).collect()
    }

    pub fn signing_request(&self) -> SigningRequest {
        SigningRequest {
            message: message_to_sign(self.round_id, &self.randomized_key, &self.votes),
            randomizer: self.randomizer,
        }
    }

    /// `signature` answers [`Self::signing_request`].
    pub fn into_ballot(self, signature: [u8; 64]) -> Result<Ballot, VoteError> {
        let message = message_to_sign(self.round_id, &self.randomized_key, &self.votes);
        self.randomized_key
            .as_verification_key()
            .verify(&message, &Signature::<SpendAuth>::from(signature))
            .map_err(|_| VoteError::InvalidSignature)?;
        Ok(Ballot {
            signature,
            ..self.unsigned_ballot()
        })
    }
}

impl fmt::Debug for SigningRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SigningRequest(hidden)")
    }
}

impl fmt::Debug for ProvenBallot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProvenBallot(hidden)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VoteError {
    ListDoesNotMatchRound,
    WrongAnswerCount,
    NoSuchOption,
    EntryNotOwned,
    ProvingFailed,
    InvalidSignature,
}

impl fmt::Display for VoteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ListDoesNotMatchRound => "the round was made for another voter list",
            Self::WrongAnswerCount => "there is not one answer for each question of the round",
            Self::NoSuchOption => "the question has no option with that number",
            Self::EntryNotOwned => "the entry is not one of this wallet's",
            Self::ProvingFailed => "the proof could not be made",
            Self::InvalidSignature => "the signature does not match the ballot",
        })
    }
}

impl std::error::Error for VoteError {}
