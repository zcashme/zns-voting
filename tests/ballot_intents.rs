mod support;

use support::{rounds::*, *};
use zns_voting::{
    round_driver::RoundQuiescence,
    round_executor::VotingError,
    round_plan::{BallotIntent, Decision, NextStep},
    storage::StorageError,
};

const EVERY_QUESTION: [(u32, u32); 3] = [(1, 1), (2, 0), (3, 3)];

fn conflict_on(
    question: u32,
    result: Result<zns_voting::round_plan::RoundPlan, VotingError>,
) -> bool {
    matches!(
        result,
        Err(VotingError::Storage(StorageError::IntentConflictsWithSentVote { question_number }))
            if question_number == question
    )
}

#[test]
fn an_answer_can_change_until_its_vote_is_sent() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&bob());
    executor
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    executor.set_ballot_intents(&choices(&[(1, 0)])).unwrap();
    run(&executor);
    let waiting = executor.plan().unwrap().ballots_awaiting_signatures;
    assert_eq!(waiting.len(), 3);

    // Only the changed answer is proven again.
    let plan = executor.set_ballot_intents(&choices(&[(3, 2)])).unwrap();
    assert_eq!(plan.ballots_awaiting_signatures, waiting[..2]);
    let report = run(&executor);
    assert_eq!(
        report.finished_steps,
        [NextStep::ProveBallot {
            entry_number: BOB,
            question_number: 3
        }]
    );
    sign_waiting_ballots(&executor, &bob());
    executor.set_ballot_intents(&choices(&[(2, 2)])).unwrap();

    let report = run_and_sign(&executor, &bob());
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(
        poll.server.totals(),
        [vec![1, 0], vec![0, 0, 1], vec![0, 0, 1, 0]]
    );
    assert_eq!(poll.server.received_ballot_count(), 3);
}

#[test]
fn an_answer_cannot_change_once_its_vote_is_sent() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&bob());
    executor
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    run_and_sign(&executor, &bob());

    assert!(conflict_on(
        1,
        executor.set_ballot_intents(&choices(&[(1, 0)]))
    ));
    assert!(conflict_on(2, executor.set_ballot_intents(&skips(&[2]))));
    executor
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::NoWorkLeft
    ));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 1], vec![1, 0, 0], vec![0, 0, 0, 1]]
    );
    assert_eq!(poll.server.received_ballot_count(), 3);
}

#[test]
fn an_answer_is_locked_from_the_moment_its_vote_is_handed_over() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&bob());
    executor
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    run(&executor);
    sign_waiting_ballots(&executor, &bob());
    poll.server.lose_next_reply();
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::ServerUnreachable
    ));

    assert!(conflict_on(
        1,
        executor.set_ballot_intents(&choices(&[(1, 0)]))
    ));
    // The ballots that were not handed over yet can still change.
    executor.set_ballot_intents(&choices(&[(2, 2)])).unwrap();
    let report = run_and_sign(&executor, &bob());
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 1], vec![0, 0, 1], vec![0, 0, 0, 1]]
    );
}

#[test]
fn a_skipped_question_can_be_answered_later() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor.set_ballot_intents(&choices(&[(1, 1)])).unwrap();
    executor.set_ballot_intents(&skips(&[2, 3])).unwrap();
    let report = run_and_sign(&executor, &alice());
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 3], vec![0, 0, 0], vec![0, 0, 0, 0]]
    );

    executor.set_ballot_intents(&choices(&[(2, 1)])).unwrap();
    let report = run_and_sign(&executor, &alice());
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 3], vec![0, 3, 0], vec![0, 0, 0, 0]]
    );
    assert_eq!(report.plan.unwrap().counted_votes, 6);
    assert!(conflict_on(
        1,
        executor.set_ballot_intents(&choices(&[(1, 0)]))
    ));
}

#[test]
fn skipping_everything_sends_nothing() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor.set_ballot_intents(&skips(&[1, 2, 3])).unwrap();
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::NoWorkLeft
    ));
    assert_eq!(poll.server.received_ballot_count(), 0);
}

#[test]
fn decisions_are_saved_all_together_or_not_at_all() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&bob());
    for invalid in [(0, 0), (4, 0), (1, 2), (3, 4)] {
        let with_one_invalid = choices(&[(1, 1), (2, 0), invalid]);
        assert!(matches!(
            executor.set_ballot_intents(&with_one_invalid),
            Err(VotingError::NoSuchAnswer)
        ));
    }
    let skip_of_no_question = BallotIntent {
        question_number: 4,
        decision: Decision::Skipped,
    };
    assert!(executor.set_ballot_intents(&[skip_of_no_question]).is_err());
    assert_eq!(executor.plan().unwrap().open_questions, [1, 2, 3]);

    executor
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    run_and_sign(&executor, &bob());
    let one_conflicts = choices(&[(3, 3), (2, 2)]);
    assert!(conflict_on(2, executor.set_ballot_intents(&one_conflicts)));
}
