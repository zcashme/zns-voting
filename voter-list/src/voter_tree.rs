use std::fmt;

use zcash_address::{ConversionError, ParseError, ZcashAddress};
use zns_voting_circuit::{
    hashes::{voter_entry_hash, voter_tree_parent},
    name_vote::{VoterTreePath, VOTER_TREE_DEPTH},
};

use crate::{
    backend::{orchard::Address, pasta_curves::pallas},
    orchard_part::OrchardPart,
    Network,
};

pub const MAX_VOTERS: usize = 1 << VOTER_TREE_DEPTH;

/// The voter list: Orchard addresses in a fixed order, and the tree over them.
///
/// An entry's number is its place in the list, counted from 0. Each entry is one vote, and one
/// address can hold several. Entries fill the bottom level from the left. Every other slot is zero.
#[derive(Clone, Debug)]
pub struct VoterTree {
    addresses: Vec<Address>,
    filled_slots_by_level: Vec<Vec<pallas::Base>>,
    empty_subtree_by_level: [pallas::Base; VOTER_TREE_DEPTH + 1],
}

impl VoterTree {
    /// Takes the unified addresses in the list's order. The order is part of the root.
    pub fn new<A: AsRef<str>>(
        network: Network,
        unified_addresses: impl IntoIterator<Item = A>,
    ) -> Result<Self, VoterListError> {
        let mut addresses = Vec::new();
        for (entry_number, unified_address) in (0..).zip(unified_addresses) {
            if addresses.len() == MAX_VOTERS {
                return Err(VoterListError::TooManyVoters);
            }
            let address =
                ZcashAddress::try_from_encoded(unified_address.as_ref()).map_err(|reason| {
                    VoterListError::UnreadableAddress {
                        entry_number,
                        reason,
                    }
                })?;
            let OrchardPart(address) = address.convert_if_network(network).map_err(|reason| {
                VoterListError::UnusableAddress {
                    entry_number,
                    reason,
                }
            })?;
            addresses.push(address);
        }

        let mut empty_subtree_by_level = [pallas::Base::zero(); VOTER_TREE_DEPTH + 1];
        for level in 0..VOTER_TREE_DEPTH {
            let empty_child = empty_subtree_by_level[level];
            empty_subtree_by_level[level + 1] = voter_tree_parent(empty_child, empty_child);
        }

        let entries = (0..)
            .zip(&addresses)
            .map(|(entry_number, address)| voter_entry_hash(entry_number, address))
            .collect();
        let mut filled_slots_by_level = vec![entries];
        for level in 0..VOTER_TREE_DEPTH {
            let children: &Vec<pallas::Base> = &filled_slots_by_level[level];
            let parents = children
                .chunks(2)
                .map(|pair| {
                    let right = pair.get(1).unwrap_or(&empty_subtree_by_level[level]);
                    voter_tree_parent(pair[0], *right)
                })
                .collect();
            filled_slots_by_level.push(parents);
        }

        Ok(Self {
            addresses,
            filled_slots_by_level,
            empty_subtree_by_level,
        })
    }

    pub fn root(&self) -> pallas::Base {
        self.slot(VOTER_TREE_DEPTH, 0)
    }

    /// An entry's number is its index here.
    pub fn addresses(&self) -> &[Address] {
        &self.addresses
    }

    /// What a proof for this entry needs, or `None` if the list has no such entry.
    pub fn path(&self, entry_number: u32) -> Option<VoterTreePath> {
        let position = usize::try_from(entry_number).ok()?;
        self.addresses.get(position)?;
        let siblings = core::array::from_fn(|level| self.slot(level, (position >> level) ^ 1));
        Some(VoterTreePath::new(entry_number, siblings).expect("the entry is in the tree"))
    }

    fn slot(&self, level: usize, index: usize) -> pallas::Base {
        let filled_slots = &self.filled_slots_by_level[level];
        *filled_slots
            .get(index)
            .unwrap_or(&self.empty_subtree_by_level[level])
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum VoterListError {
    /// The entry is not a Zcash address.
    UnreadableAddress {
        entry_number: u32,
        reason: ParseError,
    },
    /// The entry's address is for another network, or has no valid Orchard part.
    UnusableAddress {
        entry_number: u32,
        reason: ConversionError<&'static str>,
    },
    TooManyVoters,
}

impl fmt::Display for VoterListError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnreadableAddress {
                entry_number,
                reason,
            } => write!(formatter, "entry {entry_number}: {reason}"),
            Self::UnusableAddress {
                entry_number,
                reason,
            } => write!(formatter, "entry {entry_number}: {reason}"),
            Self::TooManyVoters => write!(
                formatter,
                "the voter list holds at most {MAX_VOTERS} entries"
            ),
        }
    }
}

impl std::error::Error for VoterListError {}
