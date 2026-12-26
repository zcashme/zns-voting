mod support;

use std::{fs, path::PathBuf};

use support::*;
use zcash_address::unified::Receiver;
use zns_voter_list::backend::pasta_curves::group::ff::PrimeField;
use zns_voter_list::{Network, RegistrySnapshot, VoterTree};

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

/// What a wallet or an auditor works out from the registry's text.
fn outcome(registry_text: &str) -> String {
    let registrations = registry_text.lines().map(|line| {
        let (name, address) = line.split_once(' ').unwrap();
        (name.to_string(), address.to_string())
    });
    let snapshot = RegistrySnapshot::new(Network::Main, registrations).unwrap();
    let tree = VoterTree::new(&snapshot).unwrap();
    let mut outcome = format!("root {}\n", hex(tree.root().to_repr()));
    for voter in tree.voters() {
        let path = tree.path(voter.name()).unwrap();
        assert_eq!(path.root(voter.entry_hash()), tree.root());
        outcome += &format!(
            "voter {} {} {}\n",
            voter.name(),
            hex(voter.address().to_raw_address_bytes()),
            hex(voter.entry_hash().to_repr())
        );
    }
    for name in snapshot.names_without_orchard_address() {
        outcome += &format!("cannot vote {name}\n");
    }
    outcome
}

#[test]
fn a_saved_registry_still_gives_the_saved_root() {
    let registry_text = fs::read_to_string(frozen_file("registry.txt")).unwrap();
    let saved_outcome = fs::read_to_string(frozen_file("outcome.txt")).unwrap();
    assert_eq!(outcome(&registry_text), saved_outcome);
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
    let registry_text = [
        ("zebra", address_of(3)),
        ("alice", address_of(1)),
        ("sapling", sapling_only_address()),
        ("bob", address_of(2)),
        ("alice2", address_of(1)),
        ("9lives", with_every_part),
        ("transparent", transparent_address()),
        (&"a".repeat(63), address_of(5)),
        ("b", address_of(2)),
    ]
    .map(|(name, address)| format!("{name} {address}\n"))
    .concat();
    fs::write(frozen_file("outcome.txt"), outcome(&registry_text)).unwrap();
    fs::write(frozen_file("registry.txt"), registry_text).unwrap();
}
