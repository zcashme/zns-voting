mod support;

use support::{rounds::*, *};
use zns_voting::round_driver::{RoundDrivePolicy, RoundQuiescence};

const EVERY_QUESTION: [(u32, u32); 3] = [(1, 1), (2, 0), (3, 3)];
const ALICES_VOTES_COUNTED_ONCE: [&[u64]; 3] = [&[0, 3], &[3, 0, 0], &[0, 0, 0, 3]];
const ONE_STEP: RoundDrivePolicy = RoundDrivePolicy { max_dispatches: 1 };

/// A wallet app that can be killed: everything it holds in memory is dropped, and only the
/// database file is left.
struct App {
    poll: Poll,
    file: DatabaseFile,
}

impl App {
    fn new() -> Self {
        Self {
            poll: Poll::new(),
            file: DatabaseFile::new(),
        }
    }

    /// The app as it is after being started again.
    fn started(&self) -> Executor {
        self.poll.executor(self.file.open(), "account", &alice())
    }

    fn totals(&self) -> Vec<Vec<u64>> {
        self.poll.server.totals()
    }
}

#[test]
fn killing_the_app_after_every_step_counts_each_ballot_once() {
    let app = App::new();
    app.started()
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    let mut starts = 0;
    loop {
        starts += 1;
        assert!(starts < 10, "the round never finishes");
        let executor = app.started();
        match run_at(&executor, DURING_THE_ROUND, ONE_STEP).quiescence {
            RoundQuiescence::NoWorkLeft => break,
            RoundQuiescence::NeedsSignatures { .. } => {
                let requests = executor.signing_requests().unwrap();
                drop(executor);
                let signatures = alice().sign_all(&requests);
                app.started().provide_signatures(&signatures).unwrap();
            }
            RoundQuiescence::PassBudgetExhausted => {}
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(app.totals(), ALICES_VOTES_COUNTED_ONCE);
    assert_eq!(app.poll.server.received_ballot_count(), 3);
    assert_eq!(app.poll.server.voter_list_request_count(), 1);
    // One start loads the list, three prove a ballot each, and three send one each.
    assert_eq!(starts, 7);
}

#[test]
fn answers_survive_a_restart() {
    let app = App::new();
    app.started()
        .set_ballot_intents(&choices(&[(1, 1)]))
        .unwrap();
    app.started().set_ballot_intents(&skips(&[3])).unwrap();
    assert_eq!(app.started().plan().unwrap().open_questions, [2]);
}

#[test]
fn a_signature_asked_for_before_a_restart_fits_after_it() {
    let app = App::new();
    let executor = app.started();
    executor
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    run(&executor);
    let before = executor.signing_requests().unwrap();
    drop(executor);

    let after = app.started().signing_requests().unwrap();
    assert_eq!((before.len(), after.len()), (3, 3));
    for (before, after) in before.iter().zip(&after) {
        assert_eq!(before.ballot_id, after.ballot_id);
        assert_eq!(before.request.message, after.request.message);
        assert_eq!(before.request.randomizer, after.request.randomizer);
    }

    assert!(matches!(
        run(&app.started()).quiescence,
        RoundQuiescence::NeedsSignatures { .. }
    ));
    assert_eq!(app.started().signing_requests().unwrap().len(), 3);
    let signatures = alice().sign_all(&before);
    app.started().provide_signatures(&signatures).unwrap();
    assert!(matches!(
        run(&app.started()).quiescence,
        RoundQuiescence::NoWorkLeft
    ));
    assert_eq!(app.totals(), ALICES_VOTES_COUNTED_ONCE);
}

fn app_with_signed_ballots() -> App {
    let app = App::new();
    let executor = app.started();
    executor
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    run(&executor);
    sign_waiting_ballots(&executor, &alice());
    app
}

#[test]
fn a_ballot_sent_just_before_the_app_dies_is_not_sent_again() {
    let app = app_with_signed_ballots();
    app.poll.server.lose_next_reply();
    assert!(matches!(
        run(&app.started()).quiescence,
        RoundQuiescence::ServerUnreachable
    ));
    // One entry's ballot was counted: its vote on every question.
    assert_eq!(app.totals(), [vec![0, 1], vec![1, 0, 0], vec![0, 0, 0, 1]]);

    let report = run(&app.started());
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(report.plan.unwrap().counted_ballots, 3);
    assert_eq!(app.totals(), ALICES_VOTES_COUNTED_ONCE);
    assert_eq!(app.poll.server.received_ballot_count(), 3);
}

#[test]
fn a_ballot_that_never_reached_the_server_is_sent_after_a_restart() {
    let app = app_with_signed_ballots();
    app.poll.server.set_unreachable(true);
    assert!(matches!(
        run(&app.started()).quiescence,
        RoundQuiescence::ServerUnreachable
    ));
    assert!(matches!(
        run(&app.started()).quiescence,
        RoundQuiescence::ServerUnreachable
    ));
    assert_eq!(app.poll.server.received_ballot_count(), 0);

    app.poll.server.set_unreachable(false);
    assert!(matches!(
        run(&app.started()).quiescence,
        RoundQuiescence::NoWorkLeft
    ));
    assert_eq!(app.totals(), ALICES_VOTES_COUNTED_ONCE);
    assert_eq!(app.poll.server.received_ballot_count(), 3);
}

#[test]
fn a_finished_round_stays_finished_after_a_restart() {
    let app = app_with_signed_ballots();
    run(&app.started());
    for _ in 0..3 {
        let report = run(&app.started());
        assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
        assert_eq!(report.finished_steps, []);
    }
    assert_eq!(app.poll.server.received_ballot_count(), 3);
    assert_eq!(app.poll.server.voter_list_request_count(), 1);
}

#[test]
fn a_voter_list_that_did_not_match_is_remembered() {
    let round = example_round(&example_voter_tree());
    let mut with_an_entry_added = example_addresses();
    with_an_entry_added.push(Wallet::new(9).address(0));
    let app = App {
        poll: Poll::with_voter_list(round, &with_an_entry_added),
        file: DatabaseFile::new(),
    };
    app.started()
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    for _ in 0..2 {
        assert!(matches!(
            run(&app.started()).quiescence,
            RoundQuiescence::ListDoesNotMatchRound
        ));
    }
    assert_eq!(app.poll.server.voter_list_request_count(), 1);
}
