mod support;

use std::{
    future::Future,
    pin::pin,
    sync::{atomic::AtomicBool, Arc},
    task::{Context, Poll, Waker},
};

use ed25519_dalek::{Signer, SigningKey};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use support::*;
use zns_voter_list::{
    backend::{
        orchard::keys::{SpendAuthorizingKey, SpendingKey},
        pasta_curves::{group::ff::PrimeField, pallas},
        spend_auth_randomizer,
    },
    Network,
};
use zns_voting::{
    poll::{Question, Round, RoundSetup, VoteOption},
    round_auth::round_message_to_sign,
    round_driver::RoundQuiescence,
    round_executor::{RoundBinding, RoundExecutor},
    stand_in_server::StandInServer,
    BallotIntent, Decision, NameVoteProvingKey, VotingDb,
};

#[test]
fn names_in_a_wallet_database_vote_in_a_round() {
    let (mut wallet, [anchor]) = Wallet::with_anchors();
    let memo = claim("alice", &address_of(1));
    let [_, anchor] = wallet.send(110, &[&anchor], [Send::Name(&memo), ANCHOR]);
    let memo = claim("bob", &address_of(2));
    let [bob, anchor] = wallet.send(111, &[&anchor], [Send::Name(&memo), ANCHOR]);
    let memo = then("update", "bob", &address_of(1), &bob);
    wallet.send(112, &[&bob], [Send::Name(&memo)]);
    let memo = claim("carol", &address_of(3));
    let [carol, _] = wallet.send(113, &[&anchor], [Send::Name(&memo), ANCHOR]);
    let memo = then("release", "carol", &address_of(3), &carol);
    wallet.send(114, &[&carol], [Send::Name(&memo)]);

    let early = wallet.list_at(111);
    assert_eq!(early.addresses, [address_of(1), address_of(2)]);
    let list = wallet.list_at(114);
    assert_eq!(list.addresses, [address_of(1), address_of(1)]);

    let bytes = |text: &str| -> [u8; 32] { hex::decode(text).unwrap().try_into().unwrap() };
    let options = ["Yes", "No"].map(|label| VoteOption::new(label, "").unwrap());
    let setup = RoundSetup {
        chain_id: "zns-vote-1".into(),
        creation_height: 1,
        snapshot_height: list.snapshot_height,
        snapshot_block_hash: bytes(&list.snapshot_block_hash),
        voter_list_root: pallas::Base::from_repr(bytes(&list.voter_list_root)).unwrap(),
        end_time: 1,
        title: "December vote".into(),
        description: String::new(),
        discussion_url: String::new(),
    };
    let question = Question::new("Fund project X?", "", "", options.to_vec()).unwrap();
    let round = Round::new(setup, vec![question]).unwrap();
    let server = Arc::new(StandInServer::new(round.clone(), list.addresses));
    let organiser = SigningKey::from_bytes(&[7; 32]);
    let message = round_message_to_sign(&round, &server.ea_pk());
    let binding = RoundBinding {
        account_id: "account".into(),
        network: Network::Main,
        round,
        ea_pk: server.ea_pk(),
        viewing_key: viewing_key(1),
        signature: organiser.sign(&message).to_bytes(),
        trusted_keys: vec![organiser.verifying_key().to_bytes()],
    };
    let app = RoundExecutor::new(
        Arc::new(VotingDb::open_in_memory().unwrap()),
        server.clone(),
        binding,
        Arc::new(NameVoteProvingKey::build()),
    )
    .unwrap();
    app.set_ballot_intents(&[BallotIntent {
        question_number: 1,
        decision: Decision::Choice(0),
    }])
    .unwrap();
    assert!(matches!(run(&app), RoundQuiescence::NeedsSignatures { .. }));

    let spending_key = SpendingKey::from_bytes([1; 32]).unwrap();
    let requests = app.signing_requests().unwrap();
    let signatures = requests.iter().map(|waiting| {
        let randomizer = spend_auth_randomizer(&waiting.request.randomizer);
        let key = SpendAuthorizingKey::from(&spending_key).randomize(&randomizer);
        let signature = key.sign(UnwrapErr(SysRng), &waiting.request.message);
        (waiting.ballot_id, (&signature).into())
    });
    app.provide_signatures(&signatures.collect::<Vec<_>>())
        .unwrap();
    assert!(matches!(run(&app), RoundQuiescence::NoWorkLeft));
    assert_eq!(server.totals(), [[2, 0]]);
}

fn run(app: &RoundExecutor<Arc<StandInServer>>) -> RoundQuiescence {
    let cancel = AtomicBool::new(false);
    let mut run = pin!(app.run(|| 0, &cancel, |_| {}));
    match run.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(quiescence) => quiescence,
        Poll::Pending => panic!("the stand-in server never waits"),
    }
}

#[test]
fn forged_registry_notes_change_nothing() {
    let (mut wallet, [anchor]) = Wallet::with_anchors();
    let memo = claim("alice", &address_of(1));
    let [alice, anchor] = wallet.send(110, &[&anchor], [Send::Name(&memo), ANCHOR]);

    let new_name = claim("mallory", &address_of(9));
    let [fake_anchor] = wallet.send(120, &[], [ANCHOR]);
    wallet.send(121, &[], [Send::Name(&new_name), ANCHOR]);
    wallet.send(122, &[&fake_anchor], [Send::Name(&new_name), ANCHOR]);
    let stolen = then("update", "alice", &address_of(9), &alice);
    wallet.send(123, &[], [Send::Name(&stolen)]);
    let claimed_again = claim("alice", &address_of(9));
    wallet.send(124, &[], [Send::Name(&claimed_again), ANCHOR]);
    wallet.send(125, &[&anchor], [Send::Typed(&new_name), ANCHOR]);

    assert_eq!(wallet.list_at(125).addresses, [address_of(1)]);
}
