use crate::backend::orchard::primitives::redpallas::{Signature, SpendAuth};
use crate::backend::pasta_curves::pallas;

use super::{message_to_sign, Ballot, BallotError};
use crate::{
    elgamal::EaPk,
    name_vote::{NameVoteStatement, NameVoteVerifyingKey},
    poll::Round,
};

impl Ballot {
    /// Whether this ballot counts in `round`, as long as its nullifiers are new there.
    ///
    /// `ea_pk` is the key the round's votes are encrypted to. Returns every vote's nullifier, the
    /// first question's first. The caller refuses the whole ballot if the round has seen any of
    /// them before, and counts only the ciphertexts of each question's own options.
    pub fn check(
        &self,
        round: &Round,
        ea_pk: &EaPk,
        verifying_key: &NameVoteVerifyingKey,
    ) -> Result<Vec<pallas::Base>, BallotError> {
        if self.round_id != round.id() {
            return Err(BallotError::WrongRound);
        }
        if self.votes.len() != round.questions().len() {
            return Err(BallotError::WrongVoteCount);
        }

        let signature = Signature::<SpendAuth>::from(self.signature);
        let message = message_to_sign(self.round_id, &self.randomized_key, &self.votes);
        self.randomized_key
            .as_verification_key()
            .verify(&message, &signature)
            .map_err(|_| BallotError::InvalidSignature)?;

        for (question_number, vote) in (1..).zip(&self.votes) {
            let statement = NameVoteStatement {
                voter_list_root: round.setup().voter_list_root,
                poll_id: round
                    .poll_id(question_number)
                    .expect("the ballot has a vote for each question and no more"),
                nullifier: vote.nullifier,
                randomized_key: self.randomized_key.clone(),
                ea_pk: *ea_pk,
                ciphertexts: vote.ciphertexts,
            };
            verifying_key
                .verify(&statement, &vote.proof)
                .map_err(|_| BallotError::InvalidProof)?;
        }
        Ok(self.votes.iter().map(|vote| vote.nullifier).collect())
    }
}
