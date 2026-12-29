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
    ballot::{message_to_sign, Ballot, VoteFields},
    name_vote::{NameVoteProof, NameVoteProvingKey, NameVoteWitness, RandomizedKey, PROOF_SIZE},
    poll::{AnswerError, Round},
};

/// One of the wallet's entries answering one question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    /// The entry's place in the voter list, counted from 0.
    pub entry_number: u32,
    /// Question number 1 is the round's first.
    pub question_number: u32,
    /// Option 0 is the question's first.
    pub option_index: u32,
}

/// What the wallet signs for one ballot, outside this crate.
///
/// The signing key is the wallet's spend authorizing key randomized by `randomizer`. Whoever
/// sees `randomizer` can tell which entry voted.
#[derive(Clone)]
pub struct SigningRequest {
    pub message: [u8; 32],
    pub randomizer: pallas::Scalar,
}

/// A ballot that is proven and waits for its signature.
#[derive(Clone)]
pub struct ProvenBallot {
    round_id: pallas::Base,
    fields: VoteFields,
    proof: NameVoteProof,
    randomizer: pallas::Scalar,
}

impl ProvenBallot {
    /// Needs no spending key.
    ///
    /// `owned_voters` come from the list the wallet built itself. Voting is refused if the round
    /// was made for another list.
    pub fn prove(
        viewing_key: &FullViewingKey,
        owned_voters: &[OwnedVoter],
        round: &Round,
        choice: Choice,
        proving_key: &NameVoteProvingKey,
        mut rng: impl CryptoRng,
    ) -> Result<Self, VoteError> {
        let round_root = round.setup().voter_list_root;
        let is_on_another_list = |voter: &OwnedVoter| voter.voter_list_root() != round_root;
        if owned_voters.iter().any(is_on_another_list) {
            return Err(VoteError::ListDoesNotMatchRound);
        }
        round
            .check_answer(choice.question_number, choice.option_index)
            .map_err(answer_error)?;
        let poll_id = round
            .poll_id(choice.question_number)
            .map_err(answer_error)?;

        let is_chosen = |voter: &&OwnedVoter| voter.entry_number() == choice.entry_number;
        let voter = owned_voters.iter().find(is_chosen);
        let voter = voter.ok_or(VoteError::EntryNotOwned)?;
        let randomizer = pallas::Scalar::random(&mut rng);
        let witness = NameVoteWitness::new(
            viewing_key.clone(),
            voter.address,
            voter.path.clone(),
            randomizer,
        )
        .map_err(|_| VoteError::EntryNotOwned)?;
        let (statement, proof) = proving_key
            .prove(&witness, poll_id, &mut rng)
            .map_err(|_| VoteError::ProvingFailed)?;
        Ok(Self {
            round_id: round.id(),
            fields: VoteFields {
                question_number: choice.question_number,
                option_index: choice.option_index,
                nullifier: statement.nullifier,
                randomized_key: statement.randomized_key,
            },
            proof,
            randomizer,
        })
    }

    /// For the wallet's own storage, between proving and signing. Holds the vote's mask.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.round_id.to_repr().to_vec();
        bytes.extend(self.fields.question_number.to_le_bytes());
        bytes.extend(self.fields.option_index.to_le_bytes());
        bytes.extend(self.fields.nullifier.to_repr());
        bytes.extend(self.fields.randomized_key.to_bytes());
        bytes.extend(self.proof.as_bytes());
        bytes.extend(self.randomizer.to_repr());
        bytes
    }

    /// Reads what [`Self::to_bytes`] wrote.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; STORED_BALLOT_SIZE] = bytes.try_into().ok()?;
        let field = |at: usize| -> [u8; 32] { bytes[at..at + 32].try_into().expect("32 bytes") };
        let number = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
        Some(Self {
            round_id: Option::from(pallas::Base::from_repr(field(0)))?,
            fields: VoteFields {
                question_number: number(32),
                option_index: number(36),
                nullifier: Option::from(pallas::Base::from_repr(field(40)))?,
                randomized_key: RandomizedKey::from_bytes(field(72)).ok()?,
            },
            proof: NameVoteProof::try_from(&bytes[104..104 + PROOF_SIZE]).ok()?,
            randomizer: Option::from(pallas::Scalar::from_repr(field(104 + PROOF_SIZE)))?,
        })
    }

    pub fn nullifier(&self) -> pallas::Base {
        self.fields.nullifier
    }

    pub fn signing_request(&self) -> SigningRequest {
        SigningRequest {
            message: message_to_sign(self.round_id, &self.fields),
            randomizer: self.randomizer,
        }
    }

    /// `signature` answers [`Self::signing_request`].
    pub fn into_ballot(self, signature: [u8; 64]) -> Result<Ballot, VoteError> {
        let message = message_to_sign(self.round_id, &self.fields);
        let verification_key = self.fields.randomized_key.as_verification_key();
        verification_key
            .verify(&message, &Signature::<SpendAuth>::from(signature))
            .map_err(|_| VoteError::InvalidSignature)?;
        Ok(Ballot {
            round_id: self.round_id,
            fields: self.fields,
            proof: self.proof,
            signature,
        })
    }
}

const STORED_BALLOT_SIZE: usize = 32 + 4 + 4 + 32 + 32 + PROOF_SIZE + 32;

fn answer_error(error: AnswerError) -> VoteError {
    match error {
        AnswerError::NoSuchOption => VoteError::NoSuchOption,
        _ => VoteError::NoSuchQuestion,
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
    NoSuchQuestion,
    NoSuchOption,
    EntryNotOwned,
    ProvingFailed,
    InvalidSignature,
}

impl fmt::Display for VoteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ListDoesNotMatchRound => "the round was made for another voter list",
            Self::NoSuchQuestion => "the round has no question with that number",
            Self::NoSuchOption => "the question has no option with that number",
            Self::EntryNotOwned => "the entry is not one of this wallet's",
            Self::ProvingFailed => "the proof could not be made",
            Self::InvalidSignature => "the signature does not match the ballot",
        })
    }
}

impl std::error::Error for VoteError {}
