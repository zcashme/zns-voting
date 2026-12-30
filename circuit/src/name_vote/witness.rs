use crate::backend::{nullifier_key, spend_auth_randomizer, CircuitValue};
use core::fmt;

use crate::backend::orchard::{
    keys::{FullViewingKey, Scope, SpendValidatingKey},
    Address,
};
use crate::backend::pasta_curves::pallas;
use rand::CryptoRng;

use super::{NameVoteStatement, StatementError};
use crate::{
    elgamal::{encrypt, Ciphertext, EaPk, Randomness},
    hashes::{vote_nullifier, voter_entry_hash, voter_tree_parent},
    poll::MAX_OPTIONS,
};

pub const VOTER_TREE_DEPTH: usize = 20;

#[derive(Clone)]
pub struct VoterTreePath {
    position: u32,
    siblings: [pallas::Base; VOTER_TREE_DEPTH],
}

impl VoterTreePath {
    pub fn new(
        position: u32,
        siblings: [pallas::Base; VOTER_TREE_DEPTH],
    ) -> Result<Self, WitnessError> {
        if position >= 1 << VOTER_TREE_DEPTH {
            return Err(WitnessError::PositionOutsideTree);
        }
        Ok(Self { position, siblings })
    }

    pub fn root(&self, voter_entry: pallas::Base) -> pallas::Base {
        self.is_right_child().into_iter().zip(self.siblings).fold(
            voter_entry,
            |running_hash, (is_right_child, sibling)| {
                if is_right_child {
                    voter_tree_parent(sibling, running_hash)
                } else {
                    voter_tree_parent(running_hash, sibling)
                }
            },
        )
    }

    /// The entry's place in the bottom level, counted from 0.
    pub fn position(&self) -> u32 {
        self.position
    }

    pub(super) fn is_right_child(&self) -> [bool; VOTER_TREE_DEPTH] {
        core::array::from_fn(|level| (self.position >> level) & 1 == 1)
    }

    pub fn siblings(&self) -> [pallas::Base; VOTER_TREE_DEPTH] {
        self.siblings
    }
}

/// What a vote says about one question, and what hides it.
#[derive(Clone)]
pub struct HiddenVote {
    pub(super) ea_pk: EaPk,
    /// One for each option: whether the vote is for it.
    pub(super) bits: [bool; MAX_OPTIONS],
    pub(super) randomness: [Randomness; MAX_OPTIONS],
    ciphertexts: [Ciphertext; MAX_OPTIONS],
}

impl HiddenVote {
    /// Option 0 is the question's first. No option skips the question.
    ///
    /// Every vote has [`MAX_OPTIONS`] ciphertexts, so nobody can tell a skip from a choice, or
    /// which option was chosen.
    pub fn new(
        ea_pk: EaPk,
        option_index: Option<u32>,
        mut rng: impl CryptoRng,
    ) -> Result<Self, WitnessError> {
        if option_index.is_some_and(|option_index| option_index as usize >= MAX_OPTIONS) {
            return Err(WitnessError::OptionOutsideVote);
        }
        let bits = core::array::from_fn(|index| option_index == Some(index as u32));
        let encrypted = bits.map(|bit| loop {
            let randomness = Randomness::random(&mut rng);
            if let Some(ciphertext) = encrypt(&ea_pk, bit, &randomness) {
                break (randomness, ciphertext);
            }
        });
        Ok(Self {
            ea_pk,
            bits,
            randomness: encrypted.map(|(randomness, _)| randomness),
            ciphertexts: encrypted.map(|(_, ciphertext)| ciphertext),
        })
    }

    pub fn ciphertexts(&self) -> [Ciphertext; MAX_OPTIONS] {
        self.ciphertexts
    }
}

#[derive(Clone)]
pub struct NameVoteWitness {
    pub(super) viewing_key: FullViewingKey,
    pub(super) address_scope: Scope,
    pub(super) address: Address,
    pub(super) path: VoterTreePath,
    pub(super) randomizer: pallas::Scalar,
    pub(super) vote: HiddenVote,
}

impl NameVoteWitness {
    pub fn new(
        viewing_key: FullViewingKey,
        address: Address,
        path: VoterTreePath,
        randomizer: pallas::Scalar,
        vote: HiddenVote,
    ) -> Result<Self, WitnessError> {
        let address_scope = viewing_key
            .scope_for_address(&address)
            .ok_or(WitnessError::AddressNotOwned)?;
        Ok(Self {
            viewing_key,
            address_scope,
            address,
            path,
            randomizer,
            vote,
        })
    }

    pub(super) fn entry_number(&self) -> pallas::Base {
        pallas::Base::from(u64::from(self.path.position()))
    }

    pub fn statement(&self, poll_id: pallas::Base) -> Result<NameVoteStatement, StatementError> {
        let spend_validating_key = SpendValidatingKey::from(self.viewing_key.clone());
        Ok(NameVoteStatement {
            voter_list_root: self
                .path
                .root(voter_entry_hash(self.path.position(), &self.address)),
            poll_id,
            nullifier: vote_nullifier(
                nullifier_key(&self.viewing_key).circuit_value(),
                poll_id,
                self.entry_number(),
            ),
            randomized_key: spend_validating_key
                .randomize(&spend_auth_randomizer(&self.randomizer))
                .try_into()?,
            ea_pk: self.vote.ea_pk,
            ciphertexts: self.vote.ciphertexts,
        })
    }
}

impl fmt::Debug for VoterTreePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VoterTreePath(hidden)")
    }
}

impl fmt::Debug for HiddenVote {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("HiddenVote(hidden)")
    }
}

impl fmt::Debug for NameVoteWitness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NameVoteWitness(hidden)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WitnessError {
    AddressNotOwned,
    PositionOutsideTree,
    OptionOutsideVote,
}

impl fmt::Display for WitnessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::AddressNotOwned => "the address does not belong to the viewing key",
            Self::PositionOutsideTree => "the position is outside the voter tree",
            Self::OptionOutsideVote => "a vote has no ciphertext for that option",
        })
    }
}

impl std::error::Error for WitnessError {}
