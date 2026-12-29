mod support;

use support::*;
use zcash_address::{unified::Receiver, ConversionError};
use zns_voter_list::{Network, VoterListError, VoterTree};

/// What a list is refused for when this address is its entry 2.
fn refusal(address: String) -> VoterListError {
    let addresses = [address_of(1), address_of(2), address, address_of(3)];
    VoterTree::new(Network::Main, addresses).unwrap_err()
}

#[test]
fn entries_can_share_an_address() {
    let tree = voter_tree(&[1, 1]);
    assert_eq!(tree.addresses(), [orchard_address(1), orchard_address(1)]);
    assert_ne!(tree.root(), voter_tree(&[1]).root());
}

#[test]
fn entries_keep_the_order_they_are_given_in() {
    let owners = [2, 5, 1, 4, 1];
    assert_eq!(voter_tree(&owners).addresses(), owners.map(orchard_address));
}

#[test]
fn every_address_and_its_place_change_the_root() {
    let root = voter_tree(&[1, 2, 3]).root();
    assert_eq!(root, voter_tree(&[1, 2, 3]).root());
    for another in [
        &[1, 2][..],
        &[1, 2, 4],
        &[2, 1, 3],
        &[1, 3, 2],
        &[1, 2, 3, 3],
    ] {
        assert_ne!(root, voter_tree(another).root(), "{another:?}");
    }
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
    let tree = VoterTree::new(Network::Main, [with_other_parts]).unwrap();
    assert_eq!(tree.addresses(), [orchard_address(1)]);
    assert_eq!(tree.root(), voter_tree(&[1]).root());
}

#[test]
fn an_address_without_a_valid_orchard_part_is_refused() {
    let invalid_orchard_part = unified_address(Network::Main, vec![Receiver::Orchard([0xff; 43])]);
    for (address, message) in [
        (
            sapling_only_address(),
            "entry 2: the address has no Orchard part",
        ),
        (invalid_orchard_part, "entry 2: the Orchard part is invalid"),
    ] {
        let refusal = refusal(address);
        assert_eq!(refusal.to_string(), message);
        assert!(matches!(
            refusal,
            VoterListError::UnusableAddress {
                entry_number: 2,
                reason: ConversionError::User(_)
            }
        ));
    }
}

#[test]
fn addresses_of_every_older_kind_are_refused() {
    for (kind, address) in older_addresses() {
        let refusal = refusal(address);
        assert!(
            matches!(
                refusal,
                VoterListError::UnusableAddress {
                    entry_number: 2,
                    reason: ConversionError::Unsupported(_)
                }
            ),
            "{kind}: {refusal}"
        );
    }
}

#[test]
fn text_that_is_not_an_address_is_refused() {
    for text in ["", "not an address", "alice"] {
        assert!(matches!(
            refusal(text.into()),
            VoterListError::UnreadableAddress {
                entry_number: 2,
                ..
            }
        ));
    }
}

#[test]
fn addresses_for_another_network_are_refused() {
    let orchard_part = Receiver::Orchard(orchard_address(3).to_raw_address_bytes());
    let testnet_address = unified_address(Network::Test, vec![orchard_part]);
    assert!(matches!(
        refusal(testnet_address.clone()),
        VoterListError::UnusableAddress {
            entry_number: 2,
            reason: ConversionError::IncorrectNetwork {
                expected: Network::Main,
                actual: Network::Test
            }
        }
    ));
    VoterTree::new(Network::Test, [testnet_address]).unwrap();
}
