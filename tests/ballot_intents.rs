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
fn an_answer_can_change_until_a_ballot_is_sent() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&bob());
    executor
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    executor.set_ballot_intents(&choices(&[(1, 0)])).unwrap();
    run(&executor);
    let waiting = executor.plan().unwrap().ballots_awaiting_signatures;
    assert_eq!(waiting.len(), 1);

    // A ballot is one signed envelope: a changed answer drops it, to be proven again.
    let plan = executor.set_ballot_intents(&choices(&[(3, 2)])).unwrap();
    assert!(plan.ballots_awaiting_signatures.is_empty());
    let report = run(&executor);
    assert_eq!(
        report.finished_steps,
        [NextStep::ProveBallot { entry_number: BOB }]
    );

    // A signed ballot that was not handed over is dropped too.
    sign_waiting_ballots(&executor, &bob());
    let plan = executor.set_ballot_intents(&choices(&[(2, 2)])).unwrap();
    assert!(plan.ballots_awaiting_signatures.is_empty());
    assert_eq!(plan.owed_ballots, 1);

    let report = run_and_sign(&executor, &bob());
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(
        poll.server.totals(),
        [vec![1, 0], vec![0, 0, 1], vec![0, 0, 1, 0]]
    );
    assert_eq!(poll.server.received_ballot_count(), 1);
}

#[test]
fn saving_the_same_answers_again_keeps_the_ballots() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    run(&executor);
    let waiting = executor.plan().unwrap().ballots_awaiting_signatures;
    assert_eq!(waiting.len(), 3);
    let plan = executor
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    assert_eq!(plan.ballots_awaiting_signatures, waiting);
    assert!(run(&executor).finished_steps.is_empty());
}

#[test]
fn no_answer_can_change_once_a_ballot_is_sent() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&bob());
    executor
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    run_and_sign(&executor, &bob());

    for (question, option) in [(1, 0), (2, 1), (3, 0)] {
        let another_answer = choices(&[(question, option)]);
        assert!(conflict_on(
            question,
            executor.set_ballot_intents(&another_answer)
        ));
    }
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
    assert_eq!(poll.server.received_ballot_count(), 1);
}

/// Alice has three entries. Once the ballot of one is on its way, the other two cannot say
/// anything else: an answer is for all of a wallet's entries.
#[test]
fn every_answer_is_locked_from_the_moment_one_ballot_is_handed_over() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor
        .set_ballot_intents(&choices(&EVERY_QUESTION))
        .unwrap();
    run(&executor);
    sign_waiting_ballots(&executor, &alice());
    poll.server.lose_next_reply();
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::ServerUnreachable
    ));
    assert_eq!(poll.server.received_ballot_count(), 1);

    for (question, option) in [(1, 0), (2, 2), (3, 1)] {
        let another_answer = choices(&[(question, option)]);
        assert!(conflict_on(
            question,
            executor.set_ballot_intents(&another_answer)
        ));
    }
    let report = run_and_sign(&executor, &alice());
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 3], vec![3, 0, 0], vec![0, 0, 0, 3]]
    );
}

#[test]
fn a_skip_can_become_an_answer_until_a_ballot_is_sent() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor.set_ballot_intents(&choices(&[(1, 1)])).unwrap();
    executor.set_ballot_intents(&skips(&[2, 3])).unwrap();
    run(&executor);
    executor.set_ballot_intents(&choices(&[(2, 1)])).unwrap();
    let report = run_and_sign(&executor, &alice());
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 3], vec![0, 3, 0], vec![0, 0, 0, 0]]
    );
}

/// A skipped question has a vote in the ballot like any other, for no option. So it is spent.
#[test]
fn a_skipped_question_cannot_be_answered_once_a_ballot_is_sent() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor.set_ballot_intents(&choices(&[(1, 1)])).unwrap();
    executor.set_ballot_intents(&skips(&[2, 3])).unwrap();
    let report = run_and_sign(&executor, &alice());
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(report.plan.unwrap().counted_ballots, 3);
    assert_eq!(poll.server.received_ballot_count(), 3);
    assert_eq!(
        poll.server.totals(),
        [vec![0, 3], vec![0, 0, 0], vec![0, 0, 0, 0]]
    );

    assert!(conflict_on(
        2,
        executor.set_ballot_intents(&choices(&[(2, 1)]))
    ));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 3], vec![0, 0, 0], vec![0, 0, 0, 0]]
    );
}

#[test]
fn skipping_everything_sends_nothing() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor.set_ballot_intents(&skips(&[1, 2, 3])).unwrap();
    let report = run(&executor);
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(report.plan.unwrap().owed_ballots, 0);
    assert_eq!(poll.server.received_ballot_count(), 0);

    // Nothing was sent, so the wallet can still vote.
    executor.set_ballot_intents(&choices(&[(3, 0)])).unwrap();
    let report = run_and_sign(&executor, &alice());
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 0], vec![0, 0, 0], vec![3, 0, 0, 0]]
    );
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
