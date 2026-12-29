mod support;

use std::sync::Mutex;

use support::{rounds::*, *};
use zns_voting::{
    round_driver::{RoundDriveEvent, RoundDrivePolicy, RoundDriver, RoundQuiescence, RunControl},
    round_executor::{RoundHostContext, VotingError},
    round_plan::{NextStep, VoterListState},
    storage::StorageError,
    voting_server::Refusal,
};

/// The steps that prove every entry's answers to the example round's three questions.
fn proofs(entry_numbers: &[u32]) -> Vec<NextStep> {
    let mut steps = Vec::new();
    for question_number in 1..=3 {
        for &entry_number in entry_numbers {
            steps.push(NextStep::ProveBallot {
                entry_number,
                question_number,
            });
        }
    }
    steps
}

#[test]
fn a_round_runs_from_answers_to_counted_votes() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();

    let report = run(&executor);
    assert!(matches!(
        report.quiescence,
        RoundQuiescence::NeedsSignatures { .. }
    ));
    assert_eq!(
        report.finished_steps,
        [
            vec![NextStep::LoadVoterList],
            proofs(&[ALICE, ALICE2, CAROL])
        ]
        .concat()
    );
    assert_eq!(poll.server.received_ballot_count(), 0);

    sign_waiting_ballots(&executor, &alice());
    let report = run(&executor);
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    let plan = report.plan.unwrap();
    let owned_entries = plan.owned_entries.iter();
    let owned_entries: Vec<_> = owned_entries
        .map(|entry| (entry.entry_number, entry.address))
        .collect();
    assert_eq!(
        owned_entries,
        [
            (ALICE, alice().address(7)),
            (ALICE2, alice().address(7)),
            (CAROL, alice().change_address())
        ]
    );
    assert_eq!((plan.counted_votes, plan.owed_votes), (9, 0));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 3], vec![3, 0, 0], vec![0, 0, 0, 3]]
    );
    assert_eq!(poll.server.received_ballot_count(), 9);

    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::NoWorkLeft
    ));
    assert_eq!(poll.server.received_ballot_count(), 9);
    assert_eq!(poll.server.voter_list_request_count(), 1);
}

#[test]
fn ten_entries_at_one_address_are_ten_votes() {
    let voter_tree = voter_tree(&[alice().address(7); 10]);
    let poll = Poll::with_voter_list(example_round(&voter_tree), voter_tree.addresses());
    let executor = poll.fresh_executor(&alice());
    let mut intents = choices(&[(1, 1)]);
    intents.extend(skips(&[2, 3]));
    executor.set_ballot_intents(&intents).unwrap();

    let report = run_and_sign(&executor, &alice());
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    let plan = report.plan.unwrap();
    let owned_entries = plan.owned_entries.iter().map(|entry| entry.entry_number);
    assert!(owned_entries.eq(0..10));
    assert_eq!((plan.counted_votes, plan.owed_votes), (10, 0));
    assert_eq!(poll.server.totals()[0], [0, 10]);
}

#[test]
fn several_wallets_vote_in_one_round() {
    let poll = Poll::new();
    for (wallet, answers) in [
        (alice(), [(1, 1), (2, 0), (3, 3)]),
        (bob(), [(1, 0), (2, 0), (3, 1)]),
    ] {
        let executor = poll.fresh_executor(&wallet);
        executor.set_ballot_intents(&choices(&answers)).unwrap();
        let report = run_and_sign(&executor, &wallet);
        assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    }
    assert_eq!(
        poll.server.totals(),
        [vec![1, 3], vec![4, 0, 0], vec![0, 1, 0, 3]]
    );
}

#[test]
fn nothing_is_sent_while_a_question_is_open() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    let no_answers = run(&executor);
    assert!(
        matches!(no_answers.quiescence, RoundQuiescence::NeedsBallot { ref open_questions } if open_questions == &[1, 2, 3])
    );

    executor.set_ballot_intents(&choices(&[(1, 1)])).unwrap();
    let report = run(&executor);
    assert!(
        matches!(report.quiescence, RoundQuiescence::NeedsBallot { ref open_questions } if open_questions == &[2, 3])
    );
    assert_eq!(report.finished_steps, []);
    assert!(executor.signing_requests().unwrap().is_empty());
    assert_eq!(poll.server.received_ballot_count(), 0);
}

#[test]
fn a_wallet_with_no_listed_address_is_told_so() {
    let poll = Poll::new();
    let stranger = Wallet::new(9);
    let executor = poll.fresh_executor(&stranger);
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    let report = run(&executor);
    assert!(matches!(
        report.quiescence,
        RoundQuiescence::NoEligibleEntries
    ));
    assert_eq!(report.finished_steps, [NextStep::LoadVoterList]);
}

#[test]
fn a_voter_list_that_is_not_the_rounds_stops_everything() {
    let round = example_round(&example_voter_tree());
    let mut with_an_entry_added = example_addresses();
    with_an_entry_added.push(Wallet::new(9).address(0));
    let mut with_an_entry_left_out = example_addresses();
    with_an_entry_left_out.pop();
    let mut with_an_address_swapped = example_addresses();
    with_an_address_swapped[2] = Wallet::new(9).address(0);
    let mut in_another_order = example_addresses();
    in_another_order.swap(0, 2);

    for served in [
        with_an_entry_added,
        with_an_entry_left_out,
        with_an_address_swapped,
        in_another_order,
    ] {
        let poll = Poll::with_voter_list(round.clone(), &served);
        let executor = poll.fresh_executor(&alice());
        executor
            .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
            .unwrap();
        let report = run(&executor);
        assert!(matches!(
            report.quiescence,
            RoundQuiescence::ListDoesNotMatchRound
        ));
        let plan = report.plan.unwrap();
        assert_eq!(plan.voter_list, VoterListState::DoesNotMatchRound);
        assert!(plan.owned_entries.is_empty());
        assert!(executor.signing_requests().unwrap().is_empty());
        assert_eq!(poll.server.received_ballot_count(), 0);
    }
}

#[test]
fn nothing_is_proven_or_sent_after_the_round_ends() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    let too_late = run_at(&executor, AT_THE_END, RoundDrivePolicy::default());
    assert!(matches!(too_late.quiescence, RoundQuiescence::RoundEnded));
    assert!(executor.signing_requests().unwrap().is_empty());

    run(&executor);
    sign_waiting_ballots(&executor, &alice());
    let too_late = run_at(&executor, AT_THE_END, RoundDrivePolicy::default());
    assert!(matches!(too_late.quiescence, RoundQuiescence::RoundEnded));
    assert_eq!(poll.server.received_ballot_count(), 0);

    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::NoWorkLeft
    ));
}

#[test]
fn a_vote_the_server_gets_too_late_is_reported_as_the_round_ending() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    run(&executor);
    sign_waiting_ballots(&executor, &alice());
    poll.server.set_time(AT_THE_END);
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::RoundEnded
    ));
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::RoundEnded
    ));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 0], vec![0, 0, 0], vec![0, 0, 0, 0]]
    );
}

#[test]
fn a_run_stops_when_the_server_does_not_answer_and_carries_on_later() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();

    poll.server.set_unreachable(true);
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::ServerUnreachable
    ));
    poll.server.set_unreachable(false);
    run(&executor);
    sign_waiting_ballots(&executor, &alice());

    poll.server.set_unreachable(true);
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::ServerUnreachable
    ));
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::ServerUnreachable
    ));
    poll.server.set_unreachable(false);
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::NoWorkLeft
    ));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 3], vec![3, 0, 0], vec![0, 0, 0, 3]]
    );
    assert_eq!(poll.server.received_ballot_count(), 9);
}

#[test]
fn a_cancelled_run_stops_at_the_next_step_and_can_be_run_again() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    let host = || RoundHostContext {
        now_seconds: DURING_THE_ROUND,
    };

    let cancelled_before = RunControl::default();
    cancelled_before.cancel();
    let report = block_on(RoundDriver::new(&executor).run(&host, &cancelled_before, &|_| {}));
    assert!(matches!(report.quiescence, RoundQuiescence::Cancelled));
    assert_eq!(report.finished_steps, []);
    assert_eq!(poll.server.voter_list_request_count(), 0);

    let control = RunControl::default();
    let cancel_after_the_first_step = |event| {
        if event == RoundDriveEvent::StepFinished(NextStep::LoadVoterList) {
            control.cancel();
        }
    };
    let report =
        block_on(RoundDriver::new(&executor).run(&host, &control, &cancel_after_the_first_step));
    assert!(matches!(report.quiescence, RoundQuiescence::Cancelled));
    assert_eq!(report.finished_steps, [NextStep::LoadVoterList]);
    assert!(executor.signing_requests().unwrap().is_empty());

    let report = run_and_sign(&executor, &alice());
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 3], vec![3, 0, 0], vec![0, 0, 0, 3]]
    );
}

#[test]
fn a_run_does_no_more_steps_than_its_policy_allows() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    let one_step = RoundDrivePolicy { max_dispatches: 1 };
    let report = run_at(&executor, DURING_THE_ROUND, one_step);
    assert!(matches!(
        report.quiescence,
        RoundQuiescence::PassBudgetExhausted
    ));
    assert_eq!(report.finished_steps, [NextStep::LoadVoterList]);

    let no_steps = RoundDrivePolicy { max_dispatches: 0 };
    let report = run_at(&executor, DURING_THE_ROUND, no_steps);
    assert!(matches!(
        report.quiescence,
        RoundQuiescence::PassBudgetExhausted
    ));
    assert_eq!(report.finished_steps, []);
}

#[test]
fn every_step_is_reported_as_it_starts_and_finishes() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&bob());
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    let events = Mutex::new(Vec::new());
    let record = |event| events.lock().unwrap().push(event);
    let host = || RoundHostContext {
        now_seconds: DURING_THE_ROUND,
    };
    block_on(RoundDriver::new(&executor).run(&host, &RunControl::default(), &record));
    sign_waiting_ballots(&executor, &bob());
    block_on(RoundDriver::new(&executor).run(&host, &RunControl::default(), &record));
    let submissions = (1..=3).map(|ballot_id| NextStep::SubmitBallot { ballot_id });
    let expected_steps = [NextStep::LoadVoterList]
        .into_iter()
        .chain(proofs(&[BOB]))
        .chain(submissions);
    let expected_events: Vec<_> = expected_steps
        .flat_map(|step| {
            [
                RoundDriveEvent::StepStarted(step),
                RoundDriveEvent::StepFinished(step),
            ]
        })
        .collect();
    assert_eq!(*events.lock().unwrap(), expected_events);
}

#[test]
fn a_ballot_is_sent_only_once_it_is_signed() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    run(&executor);
    let requests = executor.signing_requests().unwrap();
    assert_eq!(requests.len(), 9);
    let signatures = alice().sign_all(&requests);

    let with_one_of_bobs = [&signatures[..8], &bob().sign_all(&requests[8..])].concat();
    assert!(matches!(
        executor.provide_signatures(&with_one_of_bobs),
        Err(VotingError::Vote(_))
    ));
    let for_no_ballot = [signatures[0], (requests[8].ballot_id + 1, signatures[1].1)];
    assert!(matches!(
        executor.provide_signatures(&for_no_ballot),
        Err(VotingError::NoSuchBallotAwaitingSignature)
    ));
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::NeedsSignatures { ref ballots } if ballots.len() == 9
    ));
    assert_eq!(poll.server.received_ballot_count(), 0);

    executor.provide_signatures(&signatures[..4]).unwrap();
    assert!(matches!(
        executor.provide_signatures(&signatures[..4]),
        Err(VotingError::NoSuchBallotAwaitingSignature)
    ));
    let report = run(&executor);
    assert!(matches!(
        report.quiescence,
        RoundQuiescence::NeedsSignatures { ref ballots } if ballots.len() == 5
    ));
    let plan = report.plan.unwrap();
    assert_eq!((plan.counted_votes, plan.owed_votes), (4, 5));
    assert_eq!(poll.server.received_ballot_count(), 4);

    executor.provide_signatures(&signatures[4..]).unwrap();
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::NoWorkLeft
    ));
    assert_eq!(poll.server.received_ballot_count(), 9);
}

#[test]
fn a_wallet_with_many_ballots_needs_no_extra_runs() {
    use zns_voting::poll::{Question, Round, RoundSetup, VoteOption};
    let voter_tree = example_voter_tree();
    let options = || {
        ["Yes", "No"]
            .map(|label| VoteOption::new(label, "").unwrap())
            .to_vec()
    };
    let questions = (0..23).map(|_| Question::new("A question", "", "", options()).unwrap());
    let setup = RoundSetup {
        voter_list_root: voter_tree.root(),
        ..example_round(&voter_tree).setup().clone()
    };
    let round = Round::new(setup, questions.collect()).unwrap();
    let poll = Poll::with_voter_list(round, &example_addresses());
    let executor = poll.fresh_executor(&alice());
    let every_question: Vec<_> = (1..=23)
        .map(|question_number| (question_number, 1))
        .collect();
    executor
        .set_ballot_intents(&choices(&every_question))
        .unwrap();

    run(&executor);
    sign_waiting_ballots(&executor, &alice());
    let report = run(&executor);
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    assert_eq!(poll.server.totals(), vec![vec![0, 3]; 23]);
    assert_eq!(poll.server.received_ballot_count(), 69);
}

#[test]
fn a_second_device_is_told_the_entry_has_voted() {
    let poll = Poll::new();
    let first_device = poll.fresh_executor(&bob());
    first_device
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    run_and_sign(&first_device, &bob());

    let second_device = poll.fresh_executor(&bob());
    second_device
        .set_ballot_intents(&choices(&[(1, 0), (2, 1), (3, 0)]))
        .unwrap();
    let report = run_and_sign(&second_device, &bob());
    assert!(matches!(
        report.quiescence,
        RoundQuiescence::ChainTerminal { ref ballots }
            if ballots.len() == 3 && ballots.iter().all(|(_, refusal)| *refusal == Refusal::NullifierUsed)
    ));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 1], vec![1, 0, 0], vec![0, 0, 0, 1]]
    );
}

#[test]
fn a_refused_ballot_does_not_hold_back_the_others() {
    let poll = Poll::new();
    let first_device = poll.fresh_executor(&bob());
    first_device
        .set_ballot_intents(&[choices(&[(1, 1)]), skips(&[2, 3])].concat())
        .unwrap();
    run_and_sign(&first_device, &bob());

    let second_device = poll.fresh_executor(&bob());
    second_device
        .set_ballot_intents(&[choices(&[(1, 0), (2, 1)]), skips(&[3])].concat())
        .unwrap();
    let report = run_and_sign(&second_device, &bob());
    assert!(matches!(
        report.quiescence,
        RoundQuiescence::ChainTerminal { ref ballots }
            if matches!(ballots[..], [(_, Refusal::NullifierUsed)])
    ));
    assert_eq!(report.plan.unwrap().counted_votes, 1);

    second_device
        .set_ballot_intents(&choices(&[(3, 2)]))
        .unwrap();
    assert!(matches!(
        run(&second_device).quiescence,
        RoundQuiescence::NeedsSignatures { ref ballots } if ballots.len() == 1
    ));
    sign_waiting_ballots(&second_device, &bob());
    run(&second_device);
    assert_eq!(
        poll.server.totals(),
        [vec![0, 1], vec![0, 1, 0], vec![0, 0, 1, 0]]
    );
}

#[test]
fn an_executor_is_bound_to_one_account_and_one_round() {
    let poll = Poll::new();
    let file = DatabaseFile::new();
    let database = file.open();
    let alices = poll.executor(database.clone(), "first account", &alice());
    alices
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    run(&alices);

    let binding = zns_voting::round_executor::RoundBinding {
        viewing_key: bob().viewing_key(),
        ..alices.binding().clone()
    };
    let with_another_key = zns_voting::round_executor::RoundExecutor::new(
        database.clone(),
        poll.server.clone(),
        binding,
        shared_proving_key(),
    );
    assert!(matches!(
        with_another_key.unwrap_err(),
        VotingError::Storage(StorageError::AnotherViewingKey)
    ));

    let bobs = poll.executor(database.clone(), "second account", &bob());
    let plan = bobs.plan().unwrap();
    assert_eq!(plan.open_questions, [1, 2, 3]);
    assert_eq!(plan.voter_list, VoterListState::NotLoaded);

    let mut later_setup = poll.round.setup().clone();
    later_setup.creation_height += 1;
    let later_round =
        zns_voting::poll::Round::new(later_setup, poll.round.questions().to_vec()).unwrap();
    let later_poll = Poll::with_voter_list(later_round, &example_addresses());
    let alices_in_the_later_round = later_poll.executor(database, "first account", &alice());
    let plan = alices_in_the_later_round.plan().unwrap();
    assert_eq!(plan.open_questions, [1, 2, 3]);
    assert!(plan.ballots_awaiting_signatures.is_empty());
    assert_eq!(alices.plan().unwrap().ballots_awaiting_signatures.len(), 9);
}
