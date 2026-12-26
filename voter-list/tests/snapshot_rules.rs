mod support;

use support::*;
use zcash_address::unified::Receiver;
use zns_voter_list::{Network, RegistrySnapshot, SnapshotError, VoterTree};

fn refusal(name: &str, address: String) -> SnapshotError {
    let mut registrations = registrations(&[("alice", 1), ("bob", 2)]);
    registrations.push((name.to_string(), address));
    RegistrySnapshot::new(Network::Main, registrations).unwrap_err()
}

#[test]
fn a_name_registered_twice_is_refused() {
    assert_eq!(
        refusal("alice", address_of(1)),
        SnapshotError::DuplicateName("alice".into())
    );
    assert_eq!(
        refusal("alice", address_of(3)),
        SnapshotError::DuplicateName("alice".into())
    );
    assert_eq!(
        refusal("alice", sapling_only_address()),
        SnapshotError::DuplicateName("alice".into())
    );
}

#[test]
fn two_names_can_share_an_address() {
    let snapshot = snapshot(&[("alice", 1), ("alice2", 1)]);
    assert_eq!(names(&snapshot), ["alice", "alice2"]);
    assert_eq!(
        snapshot.voters()[0].address(),
        snapshot.voters()[1].address()
    );
    assert_ne!(
        snapshot.voters()[0].entry_hash(),
        snapshot.voters()[1].entry_hash()
    );
}

#[test]
fn voters_are_sorted_by_the_letters_of_their_names() {
    let snapshot = snapshot(&[
        ("bob", 2),
        ("b", 5),
        ("alice2", 1),
        ("9lives", 4),
        ("alice", 1),
    ]);
    assert_eq!(names(&snapshot), ["9lives", "alice", "alice2", "b", "bob"]);
}

#[test]
fn the_order_of_registrations_does_not_change_the_root() {
    let in_one_order = [("carol", 3), ("alice", 1), ("bob", 2)];
    let in_another_order = [("bob", 2), ("carol", 3), ("alice", 1)];
    assert_eq!(snapshot(&in_one_order), snapshot(&in_another_order));
    assert_eq!(
        voter_tree(&in_one_order).root(),
        voter_tree(&in_another_order).root()
    );
}

#[test]
fn every_part_of_the_snapshot_changes_the_root() {
    let root = voter_tree(&[("alice", 1), ("bob", 2)]).root();
    assert_ne!(root, voter_tree(&[("alice", 1)]).root());
    assert_ne!(root, voter_tree(&[("alice", 1), ("bob", 3)]).root());
    assert_ne!(root, voter_tree(&[("alice", 1), ("bobby", 2)]).root());
    assert_ne!(root, voter_tree(&[("alice", 2), ("bob", 1)]).root());
}

#[test]
fn names_without_an_orchard_address_are_left_out_and_reported() {
    let mut registrations = registrations(&[("alice", 1), ("bob", 2)]);
    registrations.push(("sapling".into(), sapling_only_address()));
    registrations.push(("transparent".into(), transparent_address()));
    let snapshot = RegistrySnapshot::new(Network::Main, registrations).unwrap();

    assert_eq!(names(&snapshot), ["alice", "bob"]);
    assert_eq!(
        snapshot.names_without_orchard_address(),
        ["sapling", "transparent"]
    );
    assert_eq!(
        VoterTree::new(&snapshot).unwrap().root(),
        voter_tree(&[("alice", 1), ("bob", 2)]).root()
    );
}

#[test]
fn addresses_of_every_older_kind_are_left_out_and_reported() {
    let mut registrations = registrations(&[("alice", 1)]);
    registrations.extend(older_addresses().map(|(kind, address)| (kind.to_string(), address)));
    let snapshot = RegistrySnapshot::new(Network::Main, registrations).unwrap();
    assert_eq!(names(&snapshot), ["alice"]);
    assert_eq!(
        snapshot.names_without_orchard_address(),
        ["p2pkh", "p2sh", "sapling", "sprout", "tex"]
    );
}

#[test]
fn the_orchard_part_is_found_among_other_parts() {
    let orchard_part = Receiver::Orchard(orchard_address(1).to_raw_address_bytes());
    let with_other_parts = unified_address(
        Network::Main,
        vec![
            Receiver::P2pkh([7; 20]),
            Receiver::Sapling([7; 43]),
            orchard_part,
        ],
    );
    let snapshot =
        RegistrySnapshot::new(Network::Main, [("alice".to_string(), with_other_parts)]).unwrap();
    assert_eq!(snapshot.voters()[0].address(), &orchard_address(1));
}

#[test]
fn invalid_names_are_refused() {
    let too_long = "a".repeat(64);
    for name in [
        "",
        &too_long,
        "Alice",
        "alice.zec",
        "al ice",
        "al-ice",
        "alicé",
    ] {
        assert_eq!(
            refusal(name, address_of(3)),
            SnapshotError::InvalidName(name.into())
        );
    }
    let longest = "a".repeat(63);
    assert_eq!(names(&snapshot(&[(&longest, 3)])), [longest.as_str()]);
}

#[test]
fn invalid_addresses_are_refused() {
    let invalid_orchard_part = unified_address(Network::Main, vec![Receiver::Orchard([0xff; 43])]);
    for address in [String::new(), "not an address".into(), invalid_orchard_part] {
        assert_eq!(
            refusal("carol", address),
            SnapshotError::InvalidAddress("carol".into())
        );
    }
}

#[test]
fn addresses_for_another_network_are_refused() {
    let orchard_part = Receiver::Orchard(orchard_address(3).to_raw_address_bytes());
    let testnet_address = unified_address(Network::Test, vec![orchard_part]);
    assert_eq!(
        refusal("carol", testnet_address.clone()),
        SnapshotError::WrongNetwork("carol".into())
    );
    RegistrySnapshot::new(Network::Test, [("carol".to_string(), testnet_address)]).unwrap();
}
