mod support;

use support::*;
use zns_voting::eligibility::{owned_voters, OwnedVoter};

fn owned_entries(wallet: &Wallet) -> Vec<u32> {
    let voter_tree = example_voter_tree();
    let owned = owned_voters(&wallet.viewing_key(), &voter_tree);
    owned.iter().map(OwnedVoter::entry_number).collect()
}

#[test]
fn a_wallet_finds_all_of_its_entries_and_no_others() {
    assert_eq!(owned_entries(&alice()), [ALICE, ALICE2, CAROL]);
    assert_eq!(owned_entries(&bob()), [BOB]);
    assert_eq!(owned_entries(&Wallet::new(3)), [DAVE, ERIN]);
}

#[test]
fn a_wallet_with_no_listed_address_finds_none() {
    assert!(owned_entries(&Wallet::new(9)).is_empty());
}

#[test]
fn an_entry_at_a_change_address_is_found() {
    let voter_tree = voter_tree(&[bob().address(0), alice().change_address()]);
    let owned = owned_voters(&alice().viewing_key(), &voter_tree);
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].entry_number(), 1);
    assert_eq!(owned[0].address, alice().change_address());
    assert_eq!(owned[0].voter_list_root(), voter_tree.root());
}

#[test]
fn an_entry_at_any_of_the_wallets_addresses_is_found() {
    let mut addresses = [0, 1, 7, 1_000_000]
        .map(|index| alice().address(index))
        .to_vec();
    addresses.push(bob().address(7));
    let voter_tree = voter_tree(&addresses);
    assert_eq!(owned_voters(&alice().viewing_key(), &voter_tree).len(), 4);
}

#[test]
#[ignore = "builds a list of a million entries, which takes a minute"]
fn finding_an_entry_among_a_million_is_fast_enough() {
    use zns_voting::voter_list::{Network, VoterTree, MAX_VOTERS};
    let mut addresses = vec![orchard_unified_address(&bob().address(0)); MAX_VOTERS - 1];
    addresses.push(orchard_unified_address(&alice().address(7)));
    let voter_tree = VoterTree::new(Network::Main, addresses).unwrap();

    let started = std::time::Instant::now();
    let owned = owned_voters(&alice().viewing_key(), &voter_tree);
    let elapsed = started.elapsed();
    println!(
        "found {} of {MAX_VOTERS} entries in {elapsed:.1?}",
        owned.len()
    );
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].entry_number(), MAX_VOTERS as u32 - 1);
    assert!(elapsed.as_secs() < 600);
}
