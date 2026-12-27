use std::fmt;

use crate::backend::pasta_curves::pallas;
use zns_voting_circuit::{
    hashes::voter_tree_parent,
    name_vote::{VoterTreePath, VOTER_TREE_DEPTH},
};

use crate::{RegistrySnapshot, Voter};

pub const MAX_VOTERS: usize = 1 << VOTER_TREE_DEPTH;

/// Voters fill the bottom level from the left, in the snapshot's order. Every other slot is zero.
#[derive(Clone, Debug)]
pub struct VoterTree {
    voters: Vec<Voter>,
    filled_slots_by_level: Vec<Vec<pallas::Base>>,
    empty_subtree_by_level: [pallas::Base; VOTER_TREE_DEPTH + 1],
}

impl VoterTree {
    pub fn new(snapshot: &RegistrySnapshot) -> Result<Self, TooManyVoters> {
        let voters = snapshot.voters().to_vec();
        if voters.len() > MAX_VOTERS {
            return Err(TooManyVoters);
        }

        let mut empty_subtree_by_level = [pallas::Base::zero(); VOTER_TREE_DEPTH + 1];
        for level in 0..VOTER_TREE_DEPTH {
            let empty_child = empty_subtree_by_level[level];
            empty_subtree_by_level[level + 1] = voter_tree_parent(empty_child, empty_child);
        }

        let mut filled_slots_by_level = vec![voters.iter().map(Voter::entry_hash).collect()];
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
            voters,
            filled_slots_by_level,
            empty_subtree_by_level,
        })
    }

    pub fn root(&self) -> pallas::Base {
        self.slot(VOTER_TREE_DEPTH, 0)
    }

    /// A voter's position in the tree is its index here.
    pub fn voters(&self) -> &[Voter] {
        &self.voters
    }

    pub fn path(&self, name: &str) -> Option<VoterTreePath> {
        let position = self
            .voters
            .binary_search_by(|voter| voter.name().cmp(name))
            .ok()?;
        let siblings = core::array::from_fn(|level| self.slot(level, (position >> level) ^ 1));
        let position = u32::try_from(position).expect("at most 2^20 voters");
        Some(VoterTreePath::new(position, siblings).expect("the position is in the tree"))
    }

    fn slot(&self, level: usize, index: usize) -> pallas::Base {
        let filled_slots = &self.filled_slots_by_level[level];
        *filled_slots
            .get(index)
            .unwrap_or(&self.empty_subtree_by_level[level])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooManyVoters;

impl fmt::Display for TooManyVoters {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the voter tree holds at most {MAX_VOTERS} voters"
        )
    }
}

impl std::error::Error for TooManyVoters {}
