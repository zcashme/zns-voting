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
    ballot::{message_to_sign, BallotBatch, Vote, VoteFields, MAX_BATCH_VOTES},
    hashes::name_to_field,
    name_vote::{NameVoteProof, NameVoteProvingKey, NameVoteWitness, RandomizedKey, PROOF_SIZE},
    poll::{AnswerError, Round},
};

/// One of the wallet's names answering one question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice<'name> {
    /// The name without `.zec`.
    pub name: &'name str,
    /// Question number 1 is the round's first.
    pub question_number: u32,
    /// Option 0 is the question's first.
    pub option_index: u32,
}

/// What the wallet signs for one vote, outside this crate.
///
/// The signing key is the wallet's spend authorizing key randomized by `randomizer`. Whoever
/// sees `randomizer` can tell which name voted.
#[derive(Clone)]
pub struct SigningRequest {
    pub message: [u8; 32],
    pub randomizer: pallas::Scalar,
}

/// Votes that are proven and wait for their signatures.
#[derive(Clone)]
pub struct ProvenVotes {
    round_id: pallas::Base,
    votes: Vec<ProvenVote>,
}

#[derive(Clone)]
struct ProvenVote {
    fields: VoteFields,
    proof: NameVoteProof,
    randomizer: pallas::Scalar,
}

impl ProvenVotes {
    /// Proves every choice. Needs no spending key.
    ///
    /// `owned_voters` come from the list the wallet built itself. Voting is refused if the round
    /// was made for another list.
    pub fn prove(
        viewing_key: &FullViewingKey,
        owned_voters: &[OwnedVoter],
        round: &Round,
        choices: &[Choice<'_>],
        proving_key: &NameVoteProvingKey,
        mut rng: impl CryptoRng,
    ) -> Result<Self, VoteError> {
        let round_root = round.setup().voter_list_root;
        let is_on_another_list = |voter: &OwnedVoter| voter.voter_list_root() != round_root;
        if owned_voters.iter().any(is_on_another_list) {
            return Err(VoteError::ListDoesNotMatchRound);
        }
        if choices.is_empty() {
            return Err(VoteError::NoChoices);
        }
        if choices.len() > MAX_BATCH_VOTES {
            return Err(VoteError::TooManyChoices);
        }
        for (index, choice) in choices.iter().enumerate() {
            let is_same_vote = |earlier: &Choice<'_>| {
                earlier.name == choice.name && earlier.question_number == choice.question_number
            };
            if choices[..index].iter().any(is_same_vote) {
                return Err(VoteError::RepeatedVote);
            }
            round
                .check_answer(choice.question_number, choice.option_index)
                .map_err(answer_error)?;
        }

        let mut votes = Vec::new();
        for choice in choices {
            let voter = owned_voters.iter().find(|voter| voter.name == choice.name);
            let voter = voter.ok_or(VoteError::NameNotOwned)?;
            let randomizer = pallas::Scalar::random(&mut rng);
            let witness = NameVoteWitness::new(
                viewing_key.clone(),
                voter.address,
                name_to_field(choice.name),
                voter.path.clone(),
                randomizer,
            )
            .map_err(|_| VoteError::NameNotOwned)?;
            let poll_id = round
                .poll_id(choice.question_number)
                .map_err(answer_error)?;
            let (statement, proof) = proving_key
                .prove(&witness, poll_id, &mut rng)
                .map_err(|_| VoteError::ProvingFailed)?;
            votes.push(ProvenVote {
                fields: VoteFields {
                    question_number: choice.question_number,
                    option_index: choice.option_index,
                    nullifier: statement.nullifier,
                    randomized_key: statement.randomized_key,
                },
                proof,
                randomizer,
            });
        }
        Ok(Self {
            round_id: round.id(),
            votes,
        })
    }

    /// For the wallet's own storage, between proving and signing. Holds every vote's mask.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.round_id.to_repr().to_vec();
        for vote in &self.votes {
            bytes.extend(vote.fields.question_number.to_le_bytes());
            bytes.extend(vote.fields.option_index.to_le_bytes());
            bytes.extend(vote.fields.nullifier.to_repr());
            bytes.extend(vote.fields.randomized_key.to_bytes());
            bytes.extend(vote.proof.as_bytes());
            bytes.extend(vote.randomizer.to_repr());
        }
        bytes
    }

    /// Reads what [`Self::to_bytes`] wrote.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (round_id, votes) = bytes.split_first_chunk::<32>()?;
        let round_id = Option::from(pallas::Base::from_repr(*round_id))?;
        let (votes, rest) = votes.as_chunks::<STORED_VOTE_SIZE>();
        if votes.is_empty() || !rest.is_empty() {
            return None;
        }
        let votes = votes.iter().map(read_stored_vote).collect::<Option<_>>()?;
        Some(Self { round_id, votes })
    }

    pub fn nullifiers(&self) -> Vec<pallas::Base> {
        self.votes
            .iter()
            .map(|vote| vote.fields.nullifier)
            .collect()
    }

    /// One request per vote, in the order of the choices. Every vote signs the same message.
    pub fn signing_requests(&self) -> Vec<SigningRequest> {
        let fields: Vec<_> = self.votes.iter().map(|vote| vote.fields.clone()).collect();
        let message = message_to_sign(self.round_id, &fields);
        let request = |vote: &ProvenVote| SigningRequest {
            message,
            randomizer: vote.randomizer,
        };
        self.votes.iter().map(request).collect()
    }

    /// For exactly one choice. `signature` answers the one signing request.
    #[cfg(test)]
    pub fn into_ballot(
        self,
        signature: [u8; 64],
    ) -> Result<zns_voting_circuit::ballot::Ballot, VoteError> {
        if self.votes.len() != 1 {
            return Err(VoteError::NotASingleVote);
        }
        let round_id = self.round_id;
        let mut votes = self.into_signed_votes(&[signature])?;
        let vote = votes.pop().expect("there is one vote");
        Ok(zns_voting_circuit::ballot::Ballot { round_id, vote })
    }

    /// `signatures` answer the signing requests, in their order.
    pub fn into_batch(self, signatures: &[[u8; 64]]) -> Result<BallotBatch, VoteError> {
        let round_id = self.round_id;
        let votes = self.into_signed_votes(signatures)?;
        Ok(BallotBatch::new(round_id, votes).expect("the choices were checked when proving"))
    }

    fn into_signed_votes(self, signatures: &[[u8; 64]]) -> Result<Vec<Vote>, VoteError> {
        if signatures.len() != self.votes.len() {
            return Err(VoteError::WrongNumberOfSignatures);
        }
        let message = self.signing_requests()[0].message;
        let mut signed_votes = Vec::new();
        for (vote, signature) in self.votes.into_iter().zip(signatures) {
            let verification_key = vote.fields.randomized_key.as_verification_key();
            verification_key
                .verify(&message, &Signature::<SpendAuth>::from(*signature))
                .map_err(|_| VoteError::InvalidSignature)?;
            signed_votes.push(Vote {
                fields: vote.fields,
                proof: vote.proof,
                signature: *signature,
            });
        }
        Ok(signed_votes)
    }
}

const STORED_VOTE_SIZE: usize = 4 + 4 + 32 + 32 + PROOF_SIZE + 32;

fn read_stored_vote(bytes: &[u8; STORED_VOTE_SIZE]) -> Option<ProvenVote> {
    let field = |at: usize| -> [u8; 32] { bytes[at..at + 32].try_into().expect("32 bytes") };
    let number = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
    Some(ProvenVote {
        fields: VoteFields {
            question_number: number(0),
            option_index: number(4),
            nullifier: Option::from(pallas::Base::from_repr(field(8)))?,
            randomized_key: RandomizedKey::from_bytes(field(40)).ok()?,
        },
        proof: NameVoteProof::try_from(&bytes[72..72 + PROOF_SIZE]).ok()?,
        randomizer: Option::from(pallas::Scalar::from_repr(field(72 + PROOF_SIZE)))?,
    })
}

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

impl fmt::Debug for ProvenVotes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ProvenVotes({} votes, hidden)", self.votes.len())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VoteError {
    ListDoesNotMatchRound,
    NoChoices,
    TooManyChoices,
    RepeatedVote,
    NoSuchQuestion,
    NoSuchOption,
    NameNotOwned,
    ProvingFailed,
    NotASingleVote,
    WrongNumberOfSignatures,
    InvalidSignature,
}

impl fmt::Display for VoteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ListDoesNotMatchRound => "the round was made for another voter list",
            Self::NoChoices => "there is nothing to vote on",
            Self::TooManyChoices => "too many votes to send together",
            Self::RepeatedVote => "one name answers one question twice",
            Self::NoSuchQuestion => "the round has no question with that number",
            Self::NoSuchOption => "the question has no option with that number",
            Self::NameNotOwned => "the name is not one of this wallet's listed names",
            Self::ProvingFailed => "the proof could not be made",
            Self::NotASingleVote => "a ballot holds exactly one vote",
            Self::WrongNumberOfSignatures => "every vote needs one signature",
            Self::InvalidSignature => "a signature does not match its vote",
        })
    }
}

impl std::error::Error for VoteError {}
