use crate::backend::orchard::primitives::redpallas::{Signature, SpendAuth};
use crate::backend::pasta_curves::pallas;

use super::{message_to_sign, Ballot, BallotError};
use crate::{
    elgamal::EaPk,
    name_vote::{NameVoteStatement, NameVoteVerifyingKey},
    poll::Round,
};

impl Ballot {
    /// Whether this vote counts in `round`, as long as its nullifier is new there.
    ///
    /// `ea_pk` is the key the round's votes are encrypted to. Returns the nullifier. The caller
    /// refuses the ballot if the round has seen it before, and counts only the ciphertexts of
    /// the question's own options.
    pub fn check(
        &self,
        round: &Round,
        ea_pk: &EaPk,
        verifying_key: &NameVoteVerifyingKey,
    ) -> Result<pallas::Base, BallotError> {
        if self.round_id != round.id() {
            return Err(BallotError::WrongRound);
        }
        let fields = &self.fields;
        let poll_id = round
            .poll_id(fields.question_number)
            .map_err(|_| BallotError::NoSuchQuestion)?;

        let signature = Signature::<SpendAuth>::from(self.signature);
        fields
            .randomized_key
            .as_verification_key()
            .verify(&message_to_sign(self.round_id, fields), &signature)
            .map_err(|_| BallotError::InvalidSignature)?;

        let statement = NameVoteStatement {
            voter_list_root: round.setup().voter_list_root,
            poll_id,
            nullifier: fields.nullifier,
            randomized_key: fields.randomized_key.clone(),
            ea_pk: *ea_pk,
            ciphertexts: fields.ciphertexts,
        };
        verifying_key
            .verify(&statement, &self.proof)
            .map_err(|_| BallotError::InvalidProof)?;
        Ok(fields.nullifier)
    }
}
