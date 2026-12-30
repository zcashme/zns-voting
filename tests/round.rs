mod support;

use support::*;
use zns_voting::{round_driver::RoundQuiescence, storage::VotingDb, voting_server::Refusal};

const ANSWERS: [Option<u32>; 3] = [Some(1), Some(0), Some(3)];

#[test]
fn every_name_of_every_wallet_is_counted() {
    let election = Election::new();
    for (wallet, answers) in [
        (alice(), [Some(1), None, Some(3)]),
        (bob(), [Some(0), Some(0), Some(1)]),
    ] {
        let end = vote(&election.new_app(&wallet), &wallet, answers);
        assert!(matches!(end, RoundQuiescence::NoWorkLeft));
    }
    assert_eq!(
        election.server.totals(),
        [vec![1, 3], vec![1, 0, 0], vec![0, 1, 0, 3]]
    );
}

#[test]
fn an_app_killed_after_every_step_votes_once() {
    let election = Election::new();
    let folder = tempfile::tempdir().unwrap();
    let start = || {
        let database = VotingDb::open(folder.path().join("votes.sqlite")).unwrap();
        election.open_app(&alice(), database)
    };
    answer(&start(), ANSWERS);
    let mut starts = 0;
    loop {
        starts += 1;
        assert!(starts < 20, "the round never finishes");
        match run(&start(), 1) {
            RoundQuiescence::NoWorkLeft => break,
            RoundQuiescence::NeedsSignatures { .. } => sign(&start(), &alice()),
            RoundQuiescence::PassBudgetExhausted => {}
            other => panic!("{other:?}"),
        }
    }
    assert!(starts > 3, "the app was never killed between steps");
    assert_eq!(election.server.received_ballot_count(), 3);
    assert_eq!(
        election.server.totals(),
        [vec![0, 3], vec![3, 0, 0], vec![0, 0, 0, 3]]
    );
}

#[test]
fn a_ballot_whose_reply_is_lost_is_not_sent_twice() {
    let election = Election::new();
    let app = election.new_app(&alice());
    election.server.lose_next_reply();
    let end = vote(&app, &alice(), ANSWERS);
    assert!(matches!(end, RoundQuiescence::ServerUnreachable));
    assert_eq!(election.server.received_ballot_count(), 1);

    assert!(matches!(run(&app, 100), RoundQuiescence::NoWorkLeft));
    assert_eq!(election.server.received_ballot_count(), 3);
    assert_eq!(
        election.server.totals(),
        [vec![0, 3], vec![3, 0, 0], vec![0, 0, 0, 3]]
    );
}

#[test]
fn a_second_device_cannot_vote_again() {
    let election = Election::new();
    vote(&election.new_app(&bob()), &bob(), ANSWERS);
    let end = vote(
        &election.new_app(&bob()),
        &bob(),
        [Some(0), Some(1), Some(0)],
    );
    assert!(matches!(
        end,
        RoundQuiescence::ChainTerminal { ref ballots }
            if matches!(ballots[..], [(_, Refusal::NullifierUsed)])
    ));
    assert_eq!(
        election.server.totals(),
        [vec![0, 1], vec![1, 0, 0], vec![0, 0, 0, 1]]
    );
}
