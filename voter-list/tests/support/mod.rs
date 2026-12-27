#![allow(dead_code)]

use zcash_address::{
    unified::{self, Encoding, Receiver, Revision, Uitem},
    ToAddress, ZcashAddress,
};
use zns_voter_list::backend::orchard::{
    keys::{FullViewingKey, Scope, SpendingKey},
    Address,
};
use zns_voter_list::{Network, RegistrySnapshot, VoterTree};

pub fn viewing_key(owner: u8) -> FullViewingKey {
    (&SpendingKey::from_bytes([owner; 32]).unwrap()).into()
}

pub fn orchard_address(owner: u8) -> Address {
    viewing_key(owner).address_at(0u32, Scope::External)
}

pub fn unified_address(network: Network, receivers: Vec<Receiver>) -> String {
    let items = receivers.into_iter().map(Uitem::Data).collect();
    unified::Address::try_from_items(Revision::R0, items)
        .unwrap()
        .encode(&network)
}

/// A mainnet unified address with only this Orchard address in it.
pub fn orchard_unified_address(address: &Address) -> String {
    let orchard_part = Receiver::Orchard(address.to_raw_address_bytes());
    unified_address(Network::Main, vec![orchard_part])
}

pub fn address_of(owner: u8) -> String {
    orchard_unified_address(&orchard_address(owner))
}

pub fn sapling_only_address() -> String {
    unified_address(Network::Main, vec![Receiver::Sapling([7; 43])])
}

pub fn transparent_address() -> String {
    ZcashAddress::from_transparent_p2pkh(Network::Main, [7; 20]).encode()
}

/// One address of each kind that existed before unified addresses.
pub fn older_addresses() -> [(&'static str, String); 5] {
    [
        ("sprout", ZcashAddress::from_sprout(Network::Main, [7; 64])),
        (
            "sapling",
            ZcashAddress::from_sapling(Network::Main, [7; 43]),
        ),
        (
            "p2pkh",
            ZcashAddress::from_transparent_p2pkh(Network::Main, [7; 20]),
        ),
        (
            "p2sh",
            ZcashAddress::from_transparent_p2sh(Network::Main, [7; 20]),
        ),
        ("tex", ZcashAddress::from_tex(Network::Main, [7; 20])),
    ]
    .map(|(kind, address)| (kind, address.encode()))
}

pub fn registrations(names_and_owners: &[(&str, u8)]) -> Vec<(String, String)> {
    names_and_owners
        .iter()
        .map(|(name, owner)| (name.to_string(), address_of(*owner)))
        .collect()
}

pub fn snapshot(names_and_owners: &[(&str, u8)]) -> RegistrySnapshot {
    RegistrySnapshot::new(Network::Main, registrations(names_and_owners)).unwrap()
}

pub fn voter_tree(names_and_owners: &[(&str, u8)]) -> VoterTree {
    VoterTree::new(&snapshot(names_and_owners)).unwrap()
}

pub fn names(snapshot: &RegistrySnapshot) -> Vec<&str> {
    snapshot.voters().iter().map(|voter| voter.name()).collect()
}
