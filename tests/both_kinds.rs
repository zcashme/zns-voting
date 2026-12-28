//! A wallet that depends on `zns-voting` alone reaches both kinds of voting from one file.
#![cfg(feature = "coinholder")]

use zns_voting::zcash_voting;
use zns_voting::{
    backend::orchard::keys::SpendingKey, stand_in_server::StandInServer, Network, VotingClient,
};

#[test]
fn both_kinds_of_voting_come_from_one_dependency() {
    let spending_key = SpendingKey::from_bytes([1; 32]).unwrap();
    let voting_server = StandInServer::with_name("alice", &spending_key);
    VotingClient::open(":memory:", Network::Main, voting_server).unwrap();

    zcash_voting::round::VotingDb::open(":memory:").unwrap();
}
