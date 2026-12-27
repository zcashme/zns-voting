use std::sync::OnceLock;

use zns_voting_circuit::backend::orchard::primitives::redpallas::{SigningKey, SpendAuth};
use zns_voting_circuit::{
    ballot::{message_to_sign, Ballot, BallotBatch, Vote, VoteFields},
    name_vote::{NameVoteProof, NameVoteProvingKey, NameVoteVerifyingKey},
    poll::Round,
};

use super::fixtures::*;

pub fn proving_key() -> &'static NameVoteProvingKey {
    static KEY: OnceLock<NameVoteProvingKey> = OnceLock::new();
    KEY.get_or_init(NameVoteProvingKey::build)
}

pub fn verifying_key() -> &'static NameVoteVerifyingKey {
    static KEY: OnceLock<NameVoteVerifyingKey> = OnceLock::new();
    KEY.get_or_init(NameVoteVerifyingKey::build)
}

/// A proven vote that its owner can still sign.
pub struct UnsignedVote {
    pub fields: VoteFields,
    pub proof: NameVoteProof,
    pub signing_key: SigningKey<SpendAuth>,
}

impl UnsignedVote {
    pub fn sign(&self, message: &[u8; 32]) -> Vote {
        Vote {
            fields: self.fields.clone(),
            proof: self.proof.clone(),
            signature: sign(&self.signing_key, message),
        }
    }

    /// Signed as a vote sent alone.
    pub fn signed_alone(&self, round: &Round) -> Vote {
        self.sign(&message_to_sign(
            round.id(),
            core::slice::from_ref(&self.fields),
        ))
    }

    pub fn into_ballot(self, round: &Round) -> Ballot {
        let message = message_to_sign(round.id(), core::slice::from_ref(&self.fields));
        Ballot {
            round_id: round.id(),
            vote: self.sign(&message),
        }
    }
}

pub fn sign(signing_key: &SigningKey<SpendAuth>, message: &[u8; 32]) -> [u8; 64] {
    (&signing_key.sign(system_rng(), message)).into()
}

/// The voter at `position` in the list proves a vote for one option of one question.
pub fn prove_vote(
    voter_list: &VoterList,
    voter: &Person,
    position: usize,
    round: &Round,
    question_number: u32,
    option_index: u32,
) -> UnsignedVote {
    let randomizer = random_scalar();
    let witness = voter_list.witness_with_randomizer(voter, position, randomizer);
    let poll_id = round.poll_id(question_number).unwrap();
    let (statement, proof) = proving_key()
        .prove(&witness, poll_id, system_rng())
        .unwrap();
    UnsignedVote {
        fields: VoteFields {
            question_number,
            option_index,
            nullifier: statement.nullifier,
            randomized_key: statement.randomized_key,
        },
        proof,
        signing_key: voter
            .signing_key
            .randomize(&spend_auth_randomizer(&randomizer)),
    }
}

pub fn batch_message(round: &Round, votes: &[UnsignedVote]) -> [u8; 32] {
    let fields: Vec<_> = votes.iter().map(|vote| vote.fields.clone()).collect();
    message_to_sign(round.id(), &fields)
}

pub fn sign_together(round: &Round, votes: &[UnsignedVote]) -> Vec<Vote> {
    let message = batch_message(round, votes);
    votes.iter().map(|vote| vote.sign(&message)).collect()
}

pub fn batch(round: &Round, votes: &[UnsignedVote]) -> BallotBatch {
    BallotBatch::new(round.id(), sign_together(round, votes)).unwrap()
}
