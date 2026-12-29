mod support;

use std::{fs, path::PathBuf};

use support::*;
use zcash_address::unified::Receiver;
use zns_voter_list::backend::pasta_curves::group::ff::PrimeField;
use zns_voter_list::{Network, VoterTree};
use zns_voting_circuit::hashes::voter_entry_hash;

fn frozen_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/frozen")
        .join(name)
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// What a wallet or an auditor works out from the list's addresses, one on each line.
fn outcome(addresses: &str) -> String {
    let tree = VoterTree::new(Network::Main, addresses.lines()).unwrap();
    let mut outcome = format!("root {}\n", hex(tree.root().to_repr()));
    for (entry_number, address) in (0..).zip(tree.addresses()) {
        let path = tree.path(entry_number).unwrap();
        let entry = voter_entry_hash(entry_number, address);
        assert_eq!(path.root(entry), tree.root());
        outcome += &format!(
            "entry {entry_number} {} {}\n",
            hex(address.to_raw_address_bytes()),
            hex(entry.to_repr())
        );
    }
    outcome
}

#[test]
fn a_saved_list_still_gives_the_saved_root() {
    let addresses = fs::read_to_string(frozen_file("addresses.txt")).unwrap();
    let saved_outcome = fs::read_to_string(frozen_file("outcome.txt")).unwrap();
    assert_eq!(outcome(&addresses), saved_outcome);
}

#[test]
#[ignore = "overwrites the frozen files"]
fn rewrite_frozen_files() {
    let orchard_part = |owner| Receiver::Orchard(orchard_address(owner).to_raw_address_bytes());
    let with_every_part = unified_address(
        Network::Main,
        vec![
            Receiver::P2pkh([7; 20]),
            Receiver::Sapling([7; 43]),
            orchard_part(4),
        ],
    );
    let addresses = [
        address_of(3),
        address_of(1),
        address_of(2),
        address_of(1),
        with_every_part,
        address_of(5),
        address_of(2),
    ]
    .map(|address| address + "\n")
    .concat();
    fs::write(frozen_file("outcome.txt"), outcome(&addresses)).unwrap();
    fs::write(frozen_file("addresses.txt"), addresses).unwrap();
}
