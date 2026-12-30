use core::fmt;

use crate::backend::halo2_proofs::{
    plonk::{self, SingleVerifier},
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use crate::backend::pasta_curves::{pallas, vesta};
use rand::CryptoRng;

use super::{
    NameVoteCircuit, NameVoteStatement, NameVoteWitness, StatementError, CIRCUIT_SIZE_LOG2,
};

pub const PROOF_SIZE: usize = 4608;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameVoteProof([u8; PROOF_SIZE]);

impl NameVoteProof {
    pub fn as_bytes(&self) -> &[u8; PROOF_SIZE] {
        &self.0
    }
}

impl TryFrom<&[u8]> for NameVoteProof {
    type Error = VerificationError;

    fn try_from(bytes: &[u8]) -> Result<Self, VerificationError> {
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| VerificationError::WrongProofSize)
    }
}

#[derive(Debug)]
pub struct NameVoteProvingKey {
    params: Params<vesta::Affine>,
    proving_key: plonk::ProvingKey<vesta::Affine>,
}

impl NameVoteProvingKey {
    pub fn build() -> Self {
        let NameVoteVerifyingKey {
            params,
            verifying_key,
        } = NameVoteVerifyingKey::build();
        let proving_key = plonk::keygen_pk(&params, verifying_key, &NameVoteCircuit::default())
            .expect("the circuit fits its fixed size");
        Self {
            params,
            proving_key,
        }
    }

    pub fn prove(
        &self,
        witness: &NameVoteWitness,
        poll_id: pallas::Base,
        rng: impl CryptoRng,
    ) -> Result<(NameVoteStatement, NameVoteProof), ProvingError> {
        let statement = witness
            .statement(poll_id)
            .map_err(ProvingError::Statement)?;
        let mut transcript = Blake2bWrite::<_, _, Challenge255<_>>::init(vec![]);
        plonk::create_proof(
            &self.params,
            &self.proving_key,
            &[NameVoteCircuit::from(witness)],
            &[&[&statement.public_inputs()]],
            rng,
            &mut transcript,
        )
        .map_err(ProvingError::Halo2)?;
        let proof = NameVoteProof::try_from(transcript.finalize().as_slice())
            .expect("every proof of one circuit has the same size");
        Ok((statement, proof))
    }
}

#[derive(Debug)]
pub struct NameVoteVerifyingKey {
    params: Params<vesta::Affine>,
    verifying_key: plonk::VerifyingKey<vesta::Affine>,
}

impl NameVoteVerifyingKey {
    pub fn build() -> Self {
        let params = Params::new(CIRCUIT_SIZE_LOG2);
        let verifying_key = plonk::keygen_vk(&params, &NameVoteCircuit::default())
            .expect("the circuit fits its fixed size");
        Self {
            params,
            verifying_key,
        }
    }

    pub fn verify(
        &self,
        statement: &NameVoteStatement,
        proof: &NameVoteProof,
    ) -> Result<(), VerificationError> {
        let mut unread_proof = proof.as_bytes().as_slice();
        let mut transcript = Blake2bRead::<_, _, Challenge255<_>>::init(&mut unread_proof);
        plonk::verify_proof(
            &self.params,
            &self.verifying_key,
            SingleVerifier::new(&self.params),
            &[&[&statement.public_inputs()]],
            &mut transcript,
        )
        .map_err(|_| VerificationError::InvalidProof)?;
        if !unread_proof.is_empty() {
            return Err(VerificationError::WrongProofSize);
        }
        Ok(())
    }

    pub fn description(&self) -> String {
        format!("{:#?}", self.verifying_key.pinned())
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum ProvingError {
    Statement(StatementError),
    Halo2(plonk::Error),
}

impl fmt::Display for ProvingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Statement(error) => write!(formatter, "invalid public values: {error}"),
            Self::Halo2(error) => write!(formatter, "Halo 2 could not make the proof: {error}"),
        }
    }
}

impl std::error::Error for ProvingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Statement(error) => Some(error),
            Self::Halo2(error) => Some(error),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerificationError {
    WrongProofSize,
    InvalidProof,
}

impl fmt::Display for VerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::WrongProofSize => "the proof has the wrong size",
            Self::InvalidProof => "the proof does not prove this statement",
        })
    }
}

impl std::error::Error for VerificationError {}
