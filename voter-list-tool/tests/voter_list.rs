mod support;

use support::*;
use voter_list_tool::{Error, Registry};
use zcash_address::unified::{Encoding, Receiver, Ufvk};
use zns_voter_list::{backend::pasta_curves::group::ff::PrimeField, Network, VoterTree};

/// A wallet where alice is claimed for address 1 at block 110.
fn alice_claimed() -> (Wallet, Received, Received) {
    let (mut wallet, [anchor]) = Wallet::with_anchors();
    let memo = claim("alice", &address_of(1));
    let [alice, next_anchor] = wallet.send(110, &[&anchor], [Send::Name(&memo), ANCHOR]);
    (wallet, alice, next_anchor)
}

#[test]
fn a_claimed_name_is_on_the_list() {
    let (wallet, ..) = alice_claimed();
    assert_eq!(wallet.addresses_at(110), [address_of(1)]);
}

#[test]
fn the_list_stops_at_the_block_it_is_asked_for() {
    let (mut wallet, alice, _) = alice_claimed();
    let memo = then("update", "alice", &address_of(2), &alice);
    wallet.send(120, &[&alice], [Send::Name(&memo)]);
    assert!(wallet.addresses_at(109).is_empty());
    assert_eq!(wallet.addresses_at(119), [address_of(1)]);
    assert_eq!(wallet.addresses_at(120), [address_of(2)]);
}

#[test]
fn names_are_in_order_and_each_has_an_entry() {
    let (mut wallet, _, anchor) = alice_claimed();
    let memo = claim("zoe", &address_of(3));
    let [_, anchor] = wallet.send(111, &[&anchor], [Send::Name(&memo), ANCHOR]);
    let memo = claim("bob", &address_of(1));
    wallet.send(112, &[&anchor], [Send::Name(&memo), ANCHOR]);
    let in_order = [address_of(1), address_of(1), address_of(3)];
    assert_eq!(wallet.addresses_at(112), in_order);
}

#[test]
fn a_sale_and_a_delisting_set_the_address() {
    let (mut wallet, alice, _) = alice_claimed();
    let memo = then("sale", "alice", &address_of(2), &alice);
    let [alice] = wallet.send(120, &[&alice], [Send::Name(&memo)]);
    let memo = then("delist", "alice", &address_of(2), &alice);
    wallet.send(121, &[&alice], [Send::Name(&memo)]);
    assert_eq!(wallet.addresses_at(121), [address_of(2)]);
}

#[test]
fn a_released_name_is_off_the_list_until_it_is_claimed_again() {
    let (mut wallet, alice, anchor) = alice_claimed();
    let memo = then("release", "alice", &address_of(1), &alice);
    wallet.send(120, &[&alice], [Send::Name(&memo)]);
    let memo = claim("alice", &address_of(2));
    wallet.send(130, &[&anchor], [Send::Name(&memo), ANCHOR]);
    assert!(wallet.addresses_at(120).is_empty());
    assert_eq!(wallet.addresses_at(130), [address_of(2)]);
}

#[test]
fn an_expired_name_stays_until_it_is_released() {
    let (mut wallet, [anchor]) = Wallet::with_anchors();
    let memo = claim("alice", &address_of(1)).replace(":none:", ":1:");
    wallet.send(110, &[&anchor], [Send::Name(&memo), ANCHOR]);
    assert_eq!(wallet.addresses_at(110), [address_of(1)]);
}

#[test]
fn a_forged_claim_changes_nothing() {
    let (mut wallet, _, _) = alice_claimed();
    let memo = claim("mallory", &address_of(9));
    let [fake_anchor] = wallet.send(120, &[], [ANCHOR]);
    wallet.send(121, &[], [Send::Name(&memo), ANCHOR]);
    wallet.send(122, &[&fake_anchor], [Send::Name(&memo), ANCHOR]);
    assert_eq!(wallet.addresses_at(122), [address_of(1)]);
}

#[test]
fn a_forged_update_changes_nothing() {
    let (mut wallet, alice, anchor) = alice_claimed();
    let memo = then("update", "alice", &address_of(9), &alice);
    wallet.send(120, &[], [Send::Name(&memo)]);
    wallet.send(121, &[&anchor], [Send::Name(&memo)]);
    assert_eq!(wallet.addresses_at(121), [address_of(1)]);
}

#[test]
fn a_change_must_follow_the_names_latest_note() {
    let (mut wallet, alice, anchor) = alice_claimed();
    let memo = then("update", "alice", &address_of(2), &anchor);
    wallet.send(120, &[&alice], [Send::Name(&memo)]);
    assert_eq!(wallet.addresses_at(120), [address_of(1)]);
}

#[test]
fn a_live_name_cannot_be_claimed() {
    let (mut wallet, _, anchor) = alice_claimed();
    let memo = claim("alice", &address_of(2));
    wallet.send(120, &[&anchor], [Send::Name(&memo), ANCHOR]);
    assert_eq!(wallet.addresses_at(120), [address_of(1)]);
}

#[test]
fn an_anchor_works_once() {
    let (mut wallet, [anchor]) = Wallet::with_anchors();
    for (height, name) in [(110, "alice"), (111, "bob")] {
        let memo = claim(name, &address_of(1));
        wallet.send(height, &[&anchor], [Send::Name(&memo), ANCHOR]);
    }
    assert_eq!(wallet.addresses_at(111).len(), 1);
}

#[test]
fn a_memo_typed_into_an_ordinary_note_is_not_a_name_note() {
    let (mut wallet, [anchor]) = Wallet::with_anchors();
    let memo = claim("alice", &address_of(1));
    wallet.send(110, &[&anchor], [Send::Typed(&memo), ANCHOR]);
    assert!(wallet.addresses_at(110).is_empty());
}

#[test]
fn a_transaction_with_two_name_notes_changes_nothing() {
    let (mut wallet, [anchor]) = Wallet::with_anchors();
    let memos = ["alice", "bob"].map(|name| claim(name, &address_of(1)));
    let notes = [Send::Name(&memos[0]), Send::Name(&memos[1]), ANCHOR];
    wallet.send(110, &[&anchor], notes);
    assert!(wallet.addresses_at(110).is_empty());
}

#[test]
fn a_name_for_another_network_is_not_claimed() {
    let (mut wallet, [anchor]) = Wallet::with_anchors();
    let testnet_address = unified_address(Network::Test, Receiver::Sapling([7; 43]));
    let memo = claim("alice", &testnet_address);
    wallet.send(110, &[&anchor], [Send::Name(&memo), ANCHOR]);
    assert!(wallet.list_at(110).unwrap().1.is_empty());
    assert!(wallet.addresses_at(110).is_empty());
}

#[test]
fn transactions_in_one_block_are_taken_in_the_blocks_order() {
    let (mut wallet, [anchor]) = Wallet::with_anchors();
    let memo = claim("alice", &address_of(1));
    let [alice, _] = wallet.send_at(110, 5, &[&anchor], [Send::Name(&memo), ANCHOR]);
    let memo = then("update", "alice", &address_of(2), &alice);
    let [alice] = wallet.send_at(110, 9, &[&alice], [Send::Name(&memo)]);
    // The wallet stored this one last, but it comes between the claim and the update.
    let memo = then("update", "alice", &address_of(3), &alice);
    wallet.send_at(110, 7, &[&alice], [Send::Name(&memo)]);
    assert_eq!(wallet.addresses_at(110), [address_of(2)]);
}

#[test]
fn a_name_whose_address_cannot_vote_is_left_out() {
    let (mut wallet, _, anchor) = alice_claimed();
    let memo = claim(
        "aaron",
        &unified_address(Network::Main, Receiver::Sapling([7; 43])),
    );
    wallet.send(111, &[&anchor], [Send::Name(&memo), ANCHOR]);
    let (list, left_out) = wallet.list_at(111).unwrap();
    assert_eq!(list.addresses, [address_of(1)]);
    assert_eq!(left_out.len(), 1);
    assert_eq!(left_out[0].name, "aaron");
}

#[test]
fn the_list_has_the_blocks_hash_and_the_trees_root() {
    let (wallet, ..) = alice_claimed();
    let (list, _) = wallet.list_at(110).unwrap();
    assert_eq!(list.snapshot_height, 110);
    assert_eq!(list.snapshot_block_hash, format!("{}6e", "0".repeat(62)));
    let tree = VoterTree::new(Network::Main, &list.addresses).unwrap();
    assert_eq!(list.voter_list_root, hex::encode(tree.root().to_repr()));
}

#[test]
fn a_block_the_wallet_has_not_scanned_is_an_error() {
    let (wallet, ..) = alice_claimed();
    let error = wallet.list_at(BIRTHDAY + 100).unwrap_err();
    assert!(matches!(error, Error::BlockNotScanned(200)), "{error}");
}

#[test]
fn a_wallet_that_does_not_watch_the_registry_is_an_error() {
    let (wallet, ..) = alice_claimed();
    wallet.execute("DELETE FROM accounts WHERE id = 2");
    let error = wallet.list_at(110).unwrap_err();
    assert!(matches!(error, Error::RegistryNotWatched), "{error}");
}

#[test]
fn a_memo_the_wallet_has_not_fetched_is_an_error() {
    let (wallet, ..) = alice_claimed();
    wallet.execute("UPDATE ironwood_received_notes SET memo = NULL WHERE id = 2");
    assert!(matches!(wallet.list_at(110), Err(Error::Database(_))));
}

#[test]
fn the_registries_viewing_keys_are_for_their_networks() {
    for registry in [Registry::MAINNET, Registry::TESTNET] {
        let (network, ..) = Ufvk::decode(registry.viewing_key).unwrap();
        assert_eq!(network, registry.network);
    }
}
