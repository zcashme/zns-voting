#!/usr/bin/env python3
"""Removes one rule of the client, the planner, the executor or the driver at a time.

    python3 tests/mutations/round_session.py [name ...]
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "tests" / "mutations"))
from runner import cargo_test, run

STORAGE = "src/storage/mod.rs"
PLAN = "src/round_plan.rs"
EXECUTOR = "src/round_executor.rs"
DRIVER = "src/round_driver.rs"
CLIENT = "src/voting_client.rs"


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
    "the round never ends": [(EXECUTOR, "now_seconds >= self.binding.round.setup().end_time", "false")],
    "the round ends a second late": [(EXECUTOR, "now_seconds >= self.binding.round.setup().end_time", "now_seconds > self.binding.round.setup().end_time")],
    "handing over is not saved before sending": [(EXECUTOR, "        store.save_stage(batch_id, BatchStage::Sending, None)?;\n", "")],
    "a batch with no answer is always sent again": never(EXECUTOR, "self.server.is_counted(self.round_id, nullifier).await?"),
    "a batch with no answer is assumed counted": [(EXECUTOR, "if self.server.is_counted(self.round_id, nullifier).await? {", "if self.server.is_counted(self.round_id, nullifier).await.is_ok() {")],
    "answers are not checked against the round": [(EXECUTOR, ".map_err(|_| StepError::NoSuchAnswer)?;", ".ok();")],
    "signatures are taken for any batch": never(EXECUTOR, "!self.plan()?.batches_awaiting_signatures.contains(&batch_id)"),
    "a refused batch is recorded as counted": [(EXECUTOR, "Submission::Refused(refusal) => (BatchStage::Refused, Some(refusal)),", "Submission::Refused(_) => (BatchStage::Counted, None),")],
    "the step budget is ignored": never(DRIVER, "finished_steps.len() == max_steps"),
    "a finished step is not in the report": [(DRIVER, "finished_steps.push(step);", "if finished_steps.is_empty() { finished_steps.push(step); }")],
    "a silent server does not stop the run": [(DRIVER, "StepOutcome::ServerUnreachable => break RoundQuiescence::ServerUnreachable,", "StepOutcome::ServerUnreachable => {}")],
    "a wrong voter list is not reported": never(DRIVER, "plan.voter_list == VoterListState::DoesNotMatchRound"),
    "having no listed name is not reported": never(DRIVER, "!plan.is_eligible"),
    "waiting for signatures is not reported": never(DRIVER, "!plan.batches_awaiting_signatures.is_empty()"),
    "open questions are not reported": never(DRIVER, "!plan.open_questions.is_empty()"),
    "a refusal is not reported": never(DRIVER, "!plan.refused_batches.is_empty()"),
    "every refusal is reported as the round ending": always(DRIVER, "plan.refused_batches.iter().all(round_ended)"),
    "the round ending is reported as a refusal": never(DRIVER, "plan.refused_batches.iter().all(round_ended)"),
    "a file from another version is opened": never(STORAGE, "version != schema::VERSION && (version != 0 || table_count != 0)"),
    "names share their decisions": [(EXECUTOR, "voter_name: &self.binding.voter_name,", 'voter_name: "",')],
    "any listed name of the account may vote": [(PLAN, "owned_names.any(|name| name == store.voter_name)", "owned_names.next().is_some()")],
    "voting on nothing is allowed": never(CLIENT, "choices.is_empty()"),
    "one name can vote twice at the same time": never(CLIENT, "!votes.insert(vote.clone())"),
    "a finished call still blocks the name": [(CLIENT, "self.votes.lock().expect(NO_PANIC).remove(&self.vote);", "")],
    "an answer in a later call skips the earlier ones": [(CLIENT, ".filter(|question_number| !is_answered(question_number))", "")],
    "the user is asked to sign after the round": never(CLIENT, "now_seconds() >= end_time"),
    "an old refusal keeps new votes from being signed": [(CLIENT, "RoundQuiescence::NeedsSignatures | RoundQuiescence::ChainTerminal\n", "RoundQuiescence::NeedsSignatures\n")],
    "an old refusal fails a new vote": [(CLIENT, "None => Ok(()),", "None => Err(VotingError::AlreadyVoted),")],
    "a refused vote is reported as counted": [(CLIENT, "Some(Refusal::NullifierUsed) => Err(VotingError::AlreadyVoted),", "Some(Refusal::NullifierUsed) => Ok(()),")],
}

run(".", CHANGES, [cargo_test("--lib")])
