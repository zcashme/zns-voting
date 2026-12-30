use core::fmt;

use crate::backend::orchard::primitives::redpallas::{SpendAuth, VerificationKey};
use crate::backend::pasta_curves::{
    group::{ff::PrimeField, GroupEncoding},
    pallas,
};

use crate::{
    elgamal::{Ciphertext, EaPk, CIPHERTEXT_SIZE},
    hashes::coordinates,
    poll::MAX_OPTIONS,
};

pub(super) mod public_input_row {
    pub(crate) const VOTER_LIST_ROOT: usize = 0;
    pub(crate) const POLL_ID: usize = 1;
    pub(crate) const NULLIFIER: usize = 2;
    pub(crate) const RANDOMIZED_KEY_X: usize = 3;
    pub(crate) const RANDOMIZED_KEY_Y: usize = 4;
    pub(crate) const EA_PK_X: usize = 5;
    pub(crate) const EA_PK_Y: usize = 6;
    /// Four rows for each ciphertext: `c1.x`, `c1.y`, `c2.x`, `c2.y`.
    pub(crate) const CIPHERTEXTS: usize = 7;
    pub(crate) const COUNT: usize = CIPHERTEXTS + 4 * crate::poll::MAX_OPTIONS;
}

pub const STATEMENT_SIZE: usize = 160 + MAX_OPTIONS * CIPHERTEXT_SIZE;

/// How many public values a proof has.
pub const PUBLIC_INPUT_COUNT: usize = public_input_row::COUNT;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameVoteStatement {
    pub voter_list_root: pallas::Base,
    pub poll_id: pallas::Base,
    pub nullifier: pallas::Base,
    pub randomized_key: RandomizedKey,
    /// The key the vote is encrypted to.
    pub ea_pk: EaPk,
    /// One for each option: an encrypted 1 if the vote is for it, an encrypted 0 if not.
    pub ciphertexts: [Ciphertext; MAX_OPTIONS],
}

impl NameVoteStatement {
    pub fn to_bytes(&self) -> [u8; STATEMENT_SIZE] {
        let mut bytes = [0; STATEMENT_SIZE];
        bytes[..32].copy_from_slice(&self.voter_list_root.to_repr());
        bytes[32..64].copy_from_slice(&self.poll_id.to_repr());
        bytes[64..96].copy_from_slice(&self.nullifier.to_repr());
        bytes[96..128].copy_from_slice(&self.randomized_key.to_bytes());
        bytes[128..160].copy_from_slice(&self.ea_pk.to_bytes());
        for (ciphertext, bytes) in self
            .ciphertexts
            .iter()
            .zip(bytes[160..].chunks_exact_mut(CIPHERTEXT_SIZE))
        {
            bytes.copy_from_slice(&ciphertext.to_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: &[u8; STATEMENT_SIZE]) -> Result<Self, StatementError> {
        let chunk = |index: usize| -> [u8; 32] {
            core::array::from_fn(|offset| bytes[index * 32 + offset])
        };
        let field_element = |index| {
            Option::from(pallas::Base::from_repr(chunk(index)))
                .ok_or(StatementError::NonCanonicalFieldElement)
        };
        Ok(Self {
            voter_list_root: field_element(0)?,
            poll_id: field_element(1)?,
            nullifier: field_element(2)?,
            randomized_key: RandomizedKey::from_bytes(chunk(3))?,
            ea_pk: EaPk::from_bytes(chunk(4)).map_err(|_| StatementError::InvalidEaPk)?,
            ciphertexts: {
                let mut ciphertexts = Vec::with_capacity(MAX_OPTIONS);
                for bytes in bytes[160..].chunks_exact(CIPHERTEXT_SIZE) {
                    let bytes = bytes.try_into().expect("chunks of that size");
                    ciphertexts.push(
                        Ciphertext::from_bytes(bytes)
                            .map_err(|_| StatementError::InvalidCiphertext)?,
                    );
                }
                ciphertexts
                    .try_into()
                    .expect("the statement holds one ciphertext for each option")
            },
        })
    }

    pub fn public_inputs(&self) -> [pallas::Base; public_input_row::COUNT] {
        let [randomized_key_x, randomized_key_y] = self.randomized_key.coordinates();
        let mut public_inputs = [pallas::Base::zero(); public_input_row::COUNT];
        public_inputs[public_input_row::VOTER_LIST_ROOT] = self.voter_list_root;
        public_inputs[public_input_row::POLL_ID] = self.poll_id;
        public_inputs[public_input_row::NULLIFIER] = self.nullifier;
        public_inputs[public_input_row::RANDOMIZED_KEY_X] = randomized_key_x;
        public_inputs[public_input_row::RANDOMIZED_KEY_Y] = randomized_key_y;
        let [ea_pk_x, ea_pk_y] = coordinates(self.ea_pk.point().into());
        public_inputs[public_input_row::EA_PK_X] = ea_pk_x;
        public_inputs[public_input_row::EA_PK_Y] = ea_pk_y;
        for (index, ciphertext) in self.ciphertexts.iter().enumerate() {
            let row = public_input_row::CIPHERTEXTS + 4 * index;
            public_inputs[row..row + 4].copy_from_slice(&ciphertext.coordinates());
        }
        public_inputs
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RandomizedKey(VerificationKey<SpendAuth>);

impl RandomizedKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, StatementError> {
        VerificationKey::try_from(bytes)
            .map_err(|_| StatementError::InvalidRandomizedKey)?
            .try_into()
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        (&self.0).into()
    }

    pub fn as_verification_key(&self) -> &VerificationKey<SpendAuth> {
        &self.0
    }

    fn coordinates(&self) -> [pallas::Base; 2] {
        let point = pallas::Point::from_bytes(&self.to_bytes());
        coordinates(point.expect("a verification key holds a valid point"))
    }
}

impl TryFrom<VerificationKey<SpendAuth>> for RandomizedKey {
    type Error = StatementError;

    fn try_from(key: VerificationKey<SpendAuth>) -> Result<Self, StatementError> {
        if key.is_identity() {
            return Err(StatementError::IdentityRandomizedKey);
        }
        Ok(Self(key))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatementError {
    IdentityRandomizedKey,
    InvalidRandomizedKey,
    NonCanonicalFieldElement,
    InvalidEaPk,
    InvalidCiphertext,
}

impl fmt::Display for StatementError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::IdentityRandomizedKey => "the randomized key is the identity",
            Self::InvalidRandomizedKey => "the randomized key is not a valid key",
            Self::NonCanonicalFieldElement => "a field element is not in standard form",
            Self::InvalidEaPk => "the round's key is not a point other than the identity",
            Self::InvalidCiphertext => "a ciphertext is not two points other than the identity",
        })
    }
}

impl std::error::Error for StatementError {}
