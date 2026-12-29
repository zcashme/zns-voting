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
    "an answer can change after its vote is sent": never(STORAGE, "!disagreeing_batches(true)?.is_empty()"),
    "a changed answer keeps its old unsent vote": [(STORAGE, "for batch_id in disagreeing_batches(false)? {", "for batch_id in Vec::<i64>::new() {")],
    "repeating a sent answer is a conflict": [(STORAGE, "AND (:choice IS NULL OR option_index != :choice)", "AND (:choice IS NULL OR option_index >= 0 OR :choice = 0)")],
    "votes are proven while a question is open": [(PLAN, "!unproven_votes.is_empty() && plan.open_questions.is_empty()", "!unproven_votes.is_empty()")],
    "a skipped question counts as open": [(PLAN, ".filter(|question_number| !intents.contains_key(question_number))",
        ".filter(|question_number| !matches!(intents.get(question_number), Some(Decision::Choice(_))))")],
    "a batch with no answer is sent again unasked": [(PLAN, "plan.next_steps.push(NextStep::ConfirmBatch {", "plan.next_steps.push(NextStep::SubmitBatch {")],
    "a proven batch is sent without signatures": [(PLAN, "plan.batches_awaiting_signatures.push(batch.batch_id);", "submissions.push(NextStep::SubmitBatch { batch_id: batch.batch_id });")],
    "the voter list is not compared with the round": never(EXECUTOR, "voter_tree.root() != self.binding.round.setup().voter_list_root"),
    "the round never ends": [(EXECUTOR, "host.now_seconds >= self.binding.round.setup().end_time", "false")],
    "the round ends a second late": [(EXECUTOR, "host.now_seconds >= self.binding.round.setup().end_time", "host.now_seconds > self.binding.round.setup().end_time")],
    "handing over is not saved before sending": [(EXECUTOR, "        store.save_stage(batch_id, BatchStage::Sending, None)?;\n", "")],
    "a batch with no answer is always sent again": never(EXECUTOR, "self.server.is_counted(self.round_id, nullifier).await?"),
    "a batch with no answer is assumed counted": [(EXECUTOR, "if self.server.is_counted(self.round_id, nullifier).await? {", "if self.server.is_counted(self.round_id, nullifier).await.is_ok() {")],
    "answers are not checked against the round": [(EXECUTOR, ".map_err(|_| VotingError::NoSuchAnswer)?;", ".ok();")],
    "signatures are taken for any batch": never(EXECUTOR, "!self.plan()?.batches_awaiting_signatures.contains(&batch_id)"),
    "only the wallet's first entry votes": [(PLAN, "in owned_entries {", "in owned_entries.iter().take(1) {")],
    "an address votes once however many entries it has": [(SCHEMA, "PRIMARY KEY (round_id, account_id, position)", "PRIMARY KEY (round_id, account_id, address)")],
    "a batch can hold 51 votes": [(EXECUTOR, "unproven_votes.chunks(MAX_BATCH_VOTES)", "unproven_votes.chunks(MAX_BATCH_VOTES + 1)")],
    "a refused batch is recorded as counted": [(EXECUTOR, "Submission::Refused(refusal) => (BatchStage::Refused, Some(refusal)),", "Submission::Refused(_) => (BatchStage::Counted, None),")],
    "cancelling is ignored": never(DRIVER, "control.is_cancelled()"),
    "the step budget is ignored": never(DRIVER, "dispatch_count == self.policy.max_dispatches"),
    "a step's start is not reported": [(DRIVER, "            events.report(RoundDriveEvent::StepStarted(step));\n", "")],
    "a step's finish is not reported": [(DRIVER, "            events.report(RoundDriveEvent::StepFinished(step));\n", "")],
    "a finished step is not in the report": [(DRIVER, "            report.finished_steps.push(step);\n", "")],
    "a silent server does not stop the run": [(DRIVER, "StepOutcome::ServerUnreachable => break RoundQuiescence::ServerUnreachable,", "StepOutcome::ServerUnreachable => {}")],
    "a wrong voter list is not reported": never(DRIVER, "plan.voter_list == VoterListState::DoesNotMatchRound"),
    "having no listed entry is not reported": never(DRIVER, "plan.owned_entries.is_empty()"),
    "waiting for signatures is not reported": never(DRIVER, "!plan.batches_awaiting_signatures.is_empty()"),
    "open questions are not reported": never(DRIVER, "!plan.open_questions.is_empty()"),
    "a refusal is not reported": never(DRIVER, "!plan.refused_batches.is_empty()"),
    "every refusal is reported as the round ending": always(DRIVER, "plan.refused_batches.iter().all(round_ended)"),
    "the round ending is reported as a refusal": never(DRIVER, "plan.refused_batches.iter().all(round_ended)"),
}

run(".", CHANGES, [tests("ballot_intents", "interrupted_runs", "round_runs")])
