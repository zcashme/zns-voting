//! Makes the voter list of every live Zcash name at one block, from a wallet database.

mod names;
mod registry;
mod wallet_db;

use std::path::Path;

use serde::{Deserialize, Serialize};
use zns_voter_list::{backend::pasta_curves::group::ff::PrimeField, VoterListError, VoterTree};

pub use registry::Registry;
use wallet_db::WalletDb;

/// The voter list at one block, and what a round stores about it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoterList {
    pub snapshot_height: u32,
    /// In hex, in the byte order that nodes and explorers show.
    pub snapshot_block_hash: String,
    /// In hex, the field element's 32 bytes in little-endian order.
    pub voter_list_root: String,
    /// One for each name, sorted by name. An entry's number is its index here.
    pub addresses: Vec<String>,
}

/// A live name that is not on the list, because its address cannot vote.
#[derive(Debug)]
pub struct LeftOut {
    pub name: String,
    pub reason: VoterListError,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("the wallet database could not be read: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("the wallet does not watch the ZNS registry")]
    RegistryNotWatched,
    #[error("the wallet has not scanned block {0}")]
    BlockNotScanned(u32),
    #[error("the wallet holds a registry note that is not valid")]
    InvalidNote,
    #[error(transparent)]
    VoterList(#[from] VoterListError),
}

impl VoterList {
    /// Every name that is live after this block. The wallet must have finished syncing up to it.
    pub fn from_wallet(
        wallet: &Path,
        registry: &Registry<'_>,
        snapshot_height: u32,
    ) -> Result<(Self, Vec<LeftOut>), Error> {
        let wallet = WalletDb::open(wallet)?;
        let transactions = wallet.registry_transactions(registry, snapshot_height)?;
        let mut block_hash = wallet.block_hash(snapshot_height)?;
        block_hash.reverse();

        let mut names = names::live_names(registry, &transactions);
        let mut left_out = Vec::new();
        let tree = loop {
            let addresses = names.iter().map(|(_, address)| address);
            match VoterTree::new(registry.network, addresses) {
                Err(reason @ VoterListError::UnusableAddress { entry_number, .. }) => {
                    let (name, _) = names.remove(entry_number as usize);
                    left_out.push(LeftOut { name, reason });
                }
                tree => break tree?,
            }
        };

        let list = Self {
            snapshot_height,
            snapshot_block_hash: hex::encode(block_hash),
            voter_list_root: hex::encode(tree.root().to_repr()),
            addresses: names.into_iter().map(|(_, address)| address).collect(),
        };
        Ok((list, left_out))
    }
}
