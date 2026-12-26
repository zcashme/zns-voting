mod support;

use support::*;
use zns_voting::eligibility::owned_voters;

fn owned_names(wallet: &Wallet) -> Vec<String> {
    let voter_tree = example_voter_tree();
    let owned = owned_voters(&wallet.viewing_key(), &voter_tree);
    owned.into_iter().map(|voter| voter.name).collect()
}

#[test]
fn a_wallet_finds_all_of_its_names_and_no_others() {
    assert_eq!(owned_names(&alice()), ["alice", "alice2", "carol"]);
    assert_eq!(owned_names(&bob()), ["bob"]);
    assert_eq!(owned_names(&Wallet::new(3)), ["dave", "erin"]);
}

#[test]
fn a_wallet_with_no_listed_name_finds_none() {
    assert!(owned_names(&Wallet::new(9)).is_empty());
}

#[test]
fn a_name_at_a_change_address_is_found() {
    let voter_tree = voter_tree(&[
        ("carol", alice().change_address()),
        ("bob", bob().address(0)),
    ]);
    let owned = owned_voters(&alice().viewing_key(), &voter_tree);
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].name, "carol");
    assert_eq!(owned[0].address, alice().change_address());
    assert_eq!(owned[0].voter_list_root(), voter_tree.root());
}

#[test]
fn a_name_at_any_of_the_wallets_addresses_is_found() {
    let addresses = [0, 1, 7, 1_000_000].map(|index| alice().address(index));
    let registrations = [
        ("a", addresses[0]),
        ("b", addresses[1]),
        ("c", addresses[2]),
        ("d", addresses[3]),
        ("e", bob().address(7)),
    ];
    let voter_tree = voter_tree(&registrations);
    assert_eq!(owned_voters(&alice().viewing_key(), &voter_tree).len(), 4);
}

#[test]
#[ignore = "builds a list of a million names, which takes a minute"]
fn finding_names_among_a_million_is_fast_enough() {
    use zns_voting::voter_list::{Network, RegistrySnapshot, VoterTree, MAX_VOTERS};
    let others = orchard_unified_address(&bob().address(0));
    let registrations = (0..MAX_VOTERS - 1).map(|index| (format!("n{index}"), others.clone()));
    let alices = [(
        "alice".to_string(),
        orchard_unified_address(&alice().address(7)),
    )];
    let snapshot = RegistrySnapshot::new(Network::Main, registrations.chain(alices)).unwrap();
    let voter_tree = VoterTree::new(&snapshot).unwrap();

    let started = std::time::Instant::now();
    let owned = owned_voters(&alice().viewing_key(), &voter_tree);
    let elapsed = started.elapsed();
    println!(
        "found {} of {MAX_VOTERS} names in {elapsed:.1?}",
        owned.len()
    );
    assert_eq!(owned.len(), 1);
    assert!(elapsed.as_secs() < 600);
}
