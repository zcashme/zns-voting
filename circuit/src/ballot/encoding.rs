use crate::backend::pasta_curves::{group::ff::PrimeField, pallas};

use super::{Ballot, BallotError, VoteFields, BALLOT_SIZE};
use crate::{
    elgamal::Ciphertext,
    name_vote::{NameVoteProof, RandomizedKey, StatementError, PROOF_SIZE},
    poll::MAX_OPTIONS,
};

impl Ballot {
    pub fn to_bytes(&self) -> [u8; BALLOT_SIZE] {
        let mut bytes = self.round_id.to_repr().to_vec();
        bytes.extend(self.fields.question_number.to_le_bytes());
        for ciphertext in &self.fields.ciphertexts {
            bytes.extend(ciphertext.to_bytes());
        }
        bytes.extend(self.fields.nullifier.to_repr());
        bytes.extend(self.fields.randomized_key.to_bytes());
        bytes.extend(self.proof.as_bytes());
        bytes.extend(self.signature);
        bytes.try_into().expect("a ballot has one size")
    }

    /// Refuses every byte string but the one [`Self::to_bytes`] gives.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BallotError> {
        let mut unread = bytes;
        let round_id = read_field_element(&mut unread)?;
        let fields = read_fields(&mut unread)?;
        let proof: [u8; PROOF_SIZE] = read_array(&mut unread)?;
        let signature = read_array(&mut unread)?;
        if !unread.is_empty() {
            return Err(BallotError::WrongLength);
        }
        Ok(Self {
            round_id,
            fields,
            proof: NameVoteProof::try_from(proof.as_slice()).expect("the proof's size was read"),
            signature,
        })
    }
}

fn read_fields(unread: &mut &[u8]) -> Result<VoteFields, BallotError> {
    Ok(VoteFields {
        question_number: read_number(unread)?,
        ciphertexts: read_ciphertexts(unread)?,
        nullifier: read_field_element(unread)?,
        randomized_key: RandomizedKey::from_bytes(read_array(unread)?).map_err(
            |error| match error {
                StatementError::NonCanonicalFieldElement => BallotError::NonCanonicalFieldElement,
                _ => BallotError::InvalidRandomizedKey,
            },
        )?,
    })
}

fn read_ciphertexts(unread: &mut &[u8]) -> Result<[Ciphertext; MAX_OPTIONS], BallotError> {
    let mut ciphertexts = Vec::with_capacity(MAX_OPTIONS);
    for _ in 0..MAX_OPTIONS {
        let ciphertext = Ciphertext::from_bytes(&read_array(unread)?);
        ciphertexts.push(ciphertext.map_err(|_| BallotError::InvalidCiphertext)?);
    }
    Ok(ciphertexts
        .try_into()
        .expect("one ciphertext was read for each option"))
}

fn read_array<const SIZE: usize>(unread: &mut &[u8]) -> Result<[u8; SIZE], BallotError> {
    let (array, rest) = unread
        .split_first_chunk::<SIZE>()
        .ok_or(BallotError::WrongLength)?;
    *unread = rest;
    Ok(*array)
}

fn read_number(unread: &mut &[u8]) -> Result<u32, BallotError> {
    read_array(unread).map(u32::from_le_bytes)
}

fn read_field_element(unread: &mut &[u8]) -> Result<pallas::Base, BallotError> {
    Option::from(pallas::Base::from_repr(read_array(unread)?))
        .ok_or(BallotError::NonCanonicalFieldElement)
}
