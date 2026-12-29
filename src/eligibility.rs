use std::thread;

use crate::backend::orchard::{
    keys::{FullViewingKey, IncomingViewingKey, Scope},
    Address,
};
use zns_voter_list::VoterTree;
use zns_voting_circuit::{hashes::voter_entry_hash, name_vote::VoterTreePath};

/// One of the wallet's entries on a voter list, with what a proof needs. The list can be let go.
#[derive(Clone, Debug)]
pub struct OwnedVoter {
    pub address: Address,
    pub path: VoterTreePath,
}

impl OwnedVoter {
    /// The entry's place in the list, counted from 0.
    pub fn entry_number(&self) -> u32 {
        self.path.position()
    }

    /// The root of the list this voter was found on.
    pub fn voter_list_root(&self) -> crate::backend::pasta_curves::pallas::Base {
        let entry = voter_entry_hash(self.entry_number(), &self.address);
        self.path.root(entry)
    }
}

/// The listed entries whose address belongs to this wallet, in the list's order.
///
/// Works from the whole list on the device, so nobody learns which entries were looked for.
pub fn owned_voters(viewing_key: &FullViewingKey, voter_tree: &VoterTree) -> Vec<OwnedVoter> {
    let incoming_viewing_keys =
        [Scope::External, Scope::Internal].map(|scope| viewing_key.to_ivk(scope));
    let voters: Vec<(u32, &Address)> = (0..).zip(voter_tree.addresses()).collect();
    let worker_count = thread::available_parallelism().map_or(1, usize::from);
    let share = voters.len().div_ceil(worker_count).max(1);
    let owned: Vec<(u32, &Address)> = thread::scope(|scope| {
        let workers: Vec<_> = voters
            .chunks(share)
            .map(|voters| {
                let is_owned =
                    |(_, address): &(u32, &Address)| is_owned(&incoming_viewing_keys, address);
                scope.spawn(move || {
                    let voters = voters.iter().copied();
                    voters.filter(is_owned).collect::<Vec<_>>()
                })
            })
            .collect();
        let found = workers
            .into_iter()
            .map(|worker| worker.join().expect("no worker panics"));
        found.flatten().collect()
    });
    let with_path = |(entry_number, address): (u32, &Address)| OwnedVoter {
        address: *address,
        path: voter_tree
            .path(entry_number)
            .expect("the voter is in the tree"),
    };
    owned.into_iter().map(with_path).collect()
}

fn is_owned(incoming_viewing_keys: &[IncomingViewingKey; 2], address: &Address) -> bool {
    incoming_viewing_keys
        .iter()
        .any(|key| key.address(address.diversifier()) == *address)
}
