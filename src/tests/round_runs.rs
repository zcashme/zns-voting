use super::support::{rounds::*, *};
use crate::{
    round_driver::{RoundQuiescence, MAX_STEPS},
    round_executor::StepError,
    round_plan::{NextStep, VoterListState},
    storage::StorageError,
    voting_server::Refusal,
};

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
        RoundQuiescence::NeedsSignatures
    ));
    assert_eq!(
        report.finished_steps,
        [NextStep::LoadVoterList, NextStep::ProveVotes]
    );
    assert_eq!(poll.server.received_batch_count(), 0);

    sign_waiting_batches(&executor, &alice());
    let report = run(&executor);
    assert!(matches!(report.quiescence, RoundQuiescence::NoWorkLeft));
    let plan = executor.plan().unwrap();
    assert!(plan.is_eligible);
    assert_eq!((plan.counted_votes, plan.owed_votes), (3, 0));
    assert_eq!(
        poll.server.totals(),
        [vec![0, 1], vec![1, 0, 0], vec![0, 0, 0, 1]]
    );
    assert_eq!(poll.server.received_batch_count(), 1);

    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::NoWorkLeft
    ));
    assert_eq!(poll.server.received_batch_count(), 1);
    assert_eq!(poll.server.voter_list_request_count(), 1);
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
        [vec![1, 1], vec![2, 0, 0], vec![0, 1, 0, 1]]
    );
}

#[test]
fn nothing_is_sent_while_a_question_is_open() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    let no_answers = run(&executor);
    assert!(matches!(
        no_answers.quiescence,
        RoundQuiescence::NeedsBallot
    ));
    assert_eq!(executor.plan().unwrap().open_questions, [1, 2, 3]);

    executor.set_ballot_intents(&choices(&[(1, 1)])).unwrap();
    let report = run(&executor);
    assert!(matches!(report.quiescence, RoundQuiescence::NeedsBallot));
    assert_eq!(executor.plan().unwrap().open_questions, [2, 3]);
    assert_eq!(report.finished_steps, []);
    assert!(executor.signing_requests().unwrap().is_empty());
    assert_eq!(poll.server.received_batch_count(), 0);
}

#[test]
fn a_wallet_with_no_listed_name_is_told_so() {
    let poll = Poll::new();
    let stranger = Wallet::new(9);
    let executor = poll.fresh_executor(&stranger);
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    let report = run(&executor);
    assert!(matches!(
        report.quiescence,
        RoundQuiescence::NoEligibleNames
    ));
    assert_eq!(report.finished_steps, [NextStep::LoadVoterList]);
}

#[test]
fn a_voter_list_that_is_not_the_rounds_stops_everything() {
    let round = example_round(&example_voter_tree());
    let mut with_a_name_added = example_registrations();
    with_a_name_added.push(("mallory", Wallet::new(9).address(0)));
    let mut with_a_name_left_out = example_registrations();
    with_a_name_left_out.pop();
    let mut with_an_address_swapped = example_registrations();
    with_an_address_swapped[2].1 = Wallet::new(9).address(0);

    for served in [
        with_a_name_added,
        with_a_name_left_out,
        with_an_address_swapped,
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
        let plan = executor.plan().unwrap();
        assert_eq!(plan.voter_list, VoterListState::DoesNotMatchRound);
        assert!(!plan.is_eligible);
        assert!(executor.signing_requests().unwrap().is_empty());
        assert_eq!(poll.server.received_batch_count(), 0);
    }
}

#[test]
fn nothing_is_proven_or_sent_after_the_round_ends() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    let too_late = run_at(&executor, AT_THE_END, MAX_STEPS);
    assert!(matches!(too_late.quiescence, RoundQuiescence::RoundEnded));
    assert!(executor.signing_requests().unwrap().is_empty());

    run(&executor);
    sign_waiting_batches(&executor, &alice());
    let too_late = run_at(&executor, AT_THE_END, MAX_STEPS);
    assert!(matches!(too_late.quiescence, RoundQuiescence::RoundEnded));
    assert_eq!(poll.server.received_batch_count(), 0);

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
    sign_waiting_batches(&executor, &alice());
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
    sign_waiting_batches(&executor, &alice());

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
        [vec![0, 1], vec![1, 0, 0], vec![0, 0, 0, 1]]
    );
    assert_eq!(poll.server.received_batch_count(), 1);
}

#[test]
fn a_run_does_no_more_steps_than_it_may() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    let one_step = 1;
    let report = run_at(&executor, DURING_THE_ROUND, one_step);
    assert!(matches!(report.quiescence, RoundQuiescence::TooManySteps));
    assert_eq!(report.finished_steps, [NextStep::LoadVoterList]);

    let no_steps = 0;
    let report = run_at(&executor, DURING_THE_ROUND, no_steps);
    assert!(matches!(report.quiescence, RoundQuiescence::TooManySteps));
    assert_eq!(report.finished_steps, []);
}

#[test]
fn nothing_is_sent_until_every_vote_is_signed() {
    let poll = Poll::new();
    let executor = poll.fresh_executor(&alice());
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    run(&executor);
    let requests = executor.signing_requests().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].requests.len(), 3);
    let batch_id = requests[0].batch_id;

    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::NeedsSignatures
    ));
    let signatures = alice().sign_all(&requests[0].requests);
    for wrong in [&signatures[..2], &bob().sign_all(&requests[0].requests)[..]] {
        assert!(matches!(
            executor.provide_signatures(batch_id, wrong),
            Err(StepError::Vote(_))
        ));
    }
    assert!(matches!(
        executor.provide_signatures(batch_id + 1, &signatures),
        Err(StepError::NoSuchBatchAwaitingSignatures)
    ));
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::NeedsSignatures
    ));
    assert_eq!(poll.server.received_batch_count(), 0);

    executor.provide_signatures(batch_id, &signatures).unwrap();
    assert!(matches!(
        executor.provide_signatures(batch_id, &signatures),
        Err(StepError::NoSuchBatchAwaitingSignatures)
    ));
    assert!(matches!(
        run(&executor).quiescence,
        RoundQuiescence::NoWorkLeft
    ));
}

#[test]
fn a_second_device_is_told_the_name_has_voted() {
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
    assert!(matches!(report.quiescence, RoundQuiescence::ChainTerminal));
    assert_eq!(
        second_device.refusal_of(&[3]).unwrap(),
        Some(Refusal::NullifierUsed)
    );
    assert_eq!(
        poll.server.totals(),
        [vec![0, 1], vec![1, 0, 0], vec![0, 0, 0, 1]]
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

    let binding = crate::round_executor::RoundBinding {
        viewing_key: bob().viewing_key(),
        account_id: "first account".into(),
        voter_name: "alice".into(),
        network: crate::Network::Main,
        round: poll.round.clone(),
    };
    let with_another_key = crate::round_executor::RoundExecutor::new(
        database.clone(),
        poll.server.clone(),
        binding,
        shared_proving_key(),
    );
    assert!(matches!(
        with_another_key.unwrap_err(),
        StepError::Storage(StorageError::AnotherViewingKey)
    ));

    let bobs = poll.executor(database.clone(), "second account", &bob());
    let plan = bobs.plan().unwrap();
    assert_eq!(plan.open_questions, [1, 2, 3]);
    assert_eq!(plan.voter_list, VoterListState::NotLoaded);

    let mut later_setup = poll.round.setup().clone();
    later_setup.creation_height += 1;
    let later_round =
        crate::poll::Round::new(later_setup, poll.round.questions().to_vec()).unwrap();
    let later_poll = Poll::with_voter_list(later_round, &example_registrations());
    let alices_in_the_later_round = later_poll.executor(database, "first account", &alice());
    let plan = alices_in_the_later_round.plan().unwrap();
    assert_eq!(plan.open_questions, [1, 2, 3]);
    assert!(plan.batches_awaiting_signatures.is_empty());
    assert_eq!(alices.plan().unwrap().batches_awaiting_signatures.len(), 1);
}
