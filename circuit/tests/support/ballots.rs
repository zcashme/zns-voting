use std::sync::OnceLock;

use zns_voting_circuit::backend::orchard::primitives::redpallas::{SigningKey, SpendAuth};
use zns_voting_circuit::{
    ballot::{message_to_sign, Ballot, Vote},
    name_vote::{NameVoteProvingKey, NameVoteVerifyingKey, RandomizedKey},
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

/// A proven ballot that its owner can still sign.
pub struct UnsignedBallot {
    pub randomized_key: RandomizedKey,
    pub votes: Vec<Vote>,
    pub signing_key: SigningKey<SpendAuth>,
}

impl UnsignedBallot {
    pub fn ballot(&self, round: &Round) -> Ballot {
        let message = message_to_sign(round.id(), &self.randomized_key, &self.votes);
        Ballot {
            round_id: round.id(),
            randomized_key: self.randomized_key.clone(),
            votes: self.votes.clone(),
            signature: sign(&self.signing_key, &message),
        }
    }
}

pub fn sign(signing_key: &SigningKey<SpendAuth>, message: &[u8; 32]) -> [u8; 64] {
    (&signing_key.sign(system_rng(), message)).into()
}

/// The voter at `position` in the list proves a vote on every question, all with one randomized
/// key. Answer `n` is the option for question `n + 1`, or nothing to skip it.
pub fn prove_ballot(
    voter_list: &VoterList,
    voter: &Person,
    position: usize,
    round: &Round,
    answers: &[Option<u32>],
) -> UnsignedBallot {
    let randomizer = random_scalar();
    let mut randomized_key = None;
    let mut votes = Vec::new();
    for (question_number, answer) in (1..).zip(answers) {
        let vote = hidden_vote(*answer);
        let witness = voter_list.witness_of_vote(voter, position, randomizer, vote);
        let poll_id = round.poll_id(question_number).unwrap();
        let (statement, proof) = proving_key()
            .prove(&witness, poll_id, system_rng())
            .unwrap();
        votes.push(Vote {
            ciphertexts: statement.ciphertexts,
            nullifier: statement.nullifier,
            proof,
        });
        randomized_key = Some(statement.randomized_key);
    }
    UnsignedBallot {
        randomized_key: randomized_key.expect("a round has a question"),
        votes,
        signing_key: voter
            .signing_key
            .randomize(&spend_auth_randomizer(&randomizer)),
    }
}
