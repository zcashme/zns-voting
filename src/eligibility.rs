use std::thread;

use crate::backend::orchard::{
    keys::{FullViewingKey, IncomingViewingKey, Scope},
    Address,
};
use zns_voter_list::{Voter, VoterTree};
use zns_voting_circuit::{
    hashes::{name_to_field, voter_entry_hash},
    name_vote::VoterTreePath,
};

/// One of the wallet's names on a voter list, with what a proof needs. The list can be let go.
#[derive(Clone, Debug)]
pub struct OwnedVoter {
    /// The name without `.zec`.
    pub name: String,
    pub address: Address,
    pub path: VoterTreePath,
}

impl OwnedVoter {
    /// The root of the list this voter was found on.
    pub fn voter_list_root(&self) -> crate::backend::pasta_curves::pallas::Base {
        let entry = voter_entry_hash(name_to_field(&self.name), &self.address);
        self.path.root(entry)
    }
}

/// The listed names whose address belongs to this wallet, in the list's order.
///
/// Works from the whole list on the device, so nobody learns which names were looked for.
pub fn owned_voters(viewing_key: &FullViewingKey, voter_tree: &VoterTree) -> Vec<OwnedVoter> {
    let incoming_viewing_keys =
        [Scope::External, Scope::Internal].map(|scope| viewing_key.to_ivk(scope));
    let voters = voter_tree.voters();
    let worker_count = thread::available_parallelism().map_or(1, usize::from);
    let share = voters.len().div_ceil(worker_count).max(1);
    let owned: Vec<&Voter> = thread::scope(|scope| {
        let workers: Vec<_> = voters
            .chunks(share)
            .map(|voters| {
                let is_owned = |voter: &&Voter| is_owned(&incoming_viewing_keys, voter.address());
                scope.spawn(move || voters.iter().filter(is_owned).collect::<Vec<_>>())
            })
            .collect();
        let found = workers
            .into_iter()
            .map(|worker| worker.join().expect("no worker panics"));
        found.flatten().collect()
    });
    let with_path = |voter: &Voter| OwnedVoter {
        name: voter.name().into(),
        address: *voter.address(),
        path: voter_tree
            .path(voter.name())
            .expect("the voter is in the tree"),
    };
    owned.into_iter().map(with_path).collect()
}

fn is_owned(incoming_viewing_keys: &[IncomingViewingKey; 2], address: &Address) -> bool {
    incoming_viewing_keys
        .iter()
        .any(|key| key.address(address.diversifier()) == *address)
}
