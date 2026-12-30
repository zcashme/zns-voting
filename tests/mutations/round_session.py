#!/usr/bin/env python3
"""Removes one rule of the planner, the executor or the driver at a time.

    python3 tests/mutations/round_session.py [name ...]
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "tests" / "mutations"))
from runner import cargo_test, run, tests

STORAGE = "src/storage/mod.rs"
SCHEMA = "src/storage/schema.rs"
PLAN = "src/round_plan.rs"
EXECUTOR = "src/round_executor.rs"
DRIVER = "src/round_driver.rs"


def never(file, condition):
    return [(file, f"if {condition} {{", "if false {")]


def always(file, condition):
    return [(file, f"if {condition} {{", "if true {")]


CHANGES = {
    "an account can come back with another viewing key": always(STORAGE, "stored == viewing_key"),
    "an answer can change after a ballot is sent": never(STORAGE, "handed_over > 0"),
    "a changed answer keeps the unsent ballots": [(STORAGE, "AND account_id = :account_id AND stage < :sending\",", "AND account_id = :account_id AND stage < :sending AND 0\",")],
    "repeating a sent answer is a conflict": [(STORAGE, "if saved != Some(choice_of(decision)) {", "if true {")],
    "votes are proven while a question is open": [(PLAN, "            if plan.open_questions.is_empty() {\n                plan.next_steps.extend(proofs);", "            if true {\n                plan.next_steps.extend(proofs);")],
    "a skipped question counts as open": [(PLAN, ".filter(|question_number| !intents.contains_key(question_number))",
        ".filter(|question_number| !matches!(intents.get(question_number), Some(Decision::Choice(_))))")],
    "a ballot with no answer is sent again unasked": [(PLAN, "plan.next_steps.push(NextStep::ConfirmBallot { ballot_id });", "plan.next_steps.push(NextStep::SubmitBallot { ballot_id });")],
    "a proven ballot is sent without signatures": [(PLAN, "plan.ballots_awaiting_signatures.push(ballot_id);", "submissions.push(NextStep::SubmitBallot { ballot_id });")],
    "the voter list is not compared with the round": never(EXECUTOR, "voter_tree.root() != self.binding.round.setup().voter_list_root"),
    "the round never ends": [(EXECUTOR, "host.now_seconds >= self.binding.round.setup().end_time", "false")],
    "the round ends a second late": [(EXECUTOR, "host.now_seconds >= self.binding.round.setup().end_time", "host.now_seconds > self.binding.round.setup().end_time")],
    "handing over is not saved before sending": [(EXECUTOR, "        store.save_stage(ballot_id, BallotStage::Sending, None)?;\n", "")],
    "a ballot with no answer is always sent again": never(EXECUTOR, "self.server.is_counted(self.round_id, nullifier).await?"),
    "a ballot with no answer is assumed counted": [(EXECUTOR, "if self.server.is_counted(self.round_id, nullifier).await? {", "if self.server.is_counted(self.round_id, nullifier).await.is_ok() {")],
    "answers are not checked against the round": [(EXECUTOR, ".map_err(|_| VotingError::NoSuchAnswer)?;", ".ok();")],
    "signatures are taken for any ballot": never(EXECUTOR, "!awaiting_signatures.contains(ballot_id)"),
    "only the wallet's first entry votes": [(PLAN, "let entries = owned_entries.iter().filter(has_no_ballot);", "let entries = owned_entries.iter().take(1).filter(has_no_ballot);")],
    "a wallet that skips everything sends ballots": never(PLAN, "!intents.values().any(is_choice)"),
    "a skip is sent as a vote for the first option": [(EXECUTOR, "Decision::Skipped => Some(None),", "Decision::Skipped => Some(Some(0)),")],
    "an address votes once however many entries it has": [(SCHEMA, "PRIMARY KEY (round_id, account_id, position)", "PRIMARY KEY (round_id, account_id, address)")],
    "a refused ballot is recorded as counted": [(EXECUTOR, "Submission::Refused(refusal) => (BallotStage::Refused, Some(refusal)),", "Submission::Refused(_) => (BallotStage::Counted, None),")],
    "a refusal hides that signatures are needed": [(DRIVER, "if !plan.ballots_awaiting_signatures.is_empty() {", "if !plan.ballots_awaiting_signatures.is_empty() && plan.refused_ballots.is_empty() {")],
    "a run stops after 64 steps": [(DRIVER, "max_dispatches: 10_000", "max_dispatches: 64")],
    "good signatures are saved when one is wrong": [(EXECUTOR, "            signed_ballots.push((*ballot_id, ballot.to_bytes()));", "            self.store().save_signed_ballots(&[(*ballot_id, ballot.to_bytes())])?;\n            signed_ballots.push((*ballot_id, ballot.to_bytes()));")],
    "cancelling is ignored": never(DRIVER, "control.is_cancelled()"),
    "the step budget is ignored": never(DRIVER, "dispatch_count == self.policy.max_dispatches"),
    "a step's start is not reported": [(DRIVER, "            events.report(RoundDriveEvent::StepStarted(step));\n", "")],
    "a step's finish is not reported": [(DRIVER, "            events.report(RoundDriveEvent::StepFinished(step));\n", "")],
    "a finished step is not in the report": [(DRIVER, "            report.finished_steps.push(step);\n", "")],
    "a silent server does not stop the run": [(DRIVER, "StepOutcome::ServerUnreachable => break RoundQuiescence::ServerUnreachable,", "StepOutcome::ServerUnreachable => {}")],
    "a wrong voter list is not reported": never(DRIVER, "plan.voter_list == VoterListState::DoesNotMatchRound"),
    "having no listed entry is not reported": never(DRIVER, "plan.owned_entries.is_empty()"),
    "waiting for signatures is not reported": never(DRIVER, "!plan.ballots_awaiting_signatures.is_empty()"),
    "open questions are not reported": never(DRIVER, "!plan.open_questions.is_empty()"),
    "a refusal is not reported": never(DRIVER, "!plan.refused_ballots.is_empty()"),
    "every refusal is reported as the round ending": [(DRIVER, "plan.refused_ballots.iter().all(is_round_ended)", "true")],
    "the round ending is reported as a refusal": [(DRIVER, "plan.refused_ballots.iter().all(is_round_ended)", "false")],
}

run(".", CHANGES, [tests("ballot_intents", "interrupted_runs", "round_runs")])
