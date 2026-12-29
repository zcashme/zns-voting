use std::collections::BTreeMap;

use zns_voting_circuit::poll::Round;

use crate::{
    backend::orchard::Address,
    eligibility::OwnedVoter,
    storage::{BatchStage, RoundStore, StorageError, StoredBatch, VoterListStatus},
    vote::Choice,
    voting_server::Refusal,
};

/// The voter's decision for one question. A skip means "not now": it can become a choice later,
/// as long as no vote for the question has been handed to the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Option 0 is the question's first.
    Choice(u32),
    Skipped,
}

/// Every one of the wallet's listed entries votes this way on the question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BallotIntent {
    /// Question number 1 is the round's first.
    pub question_number: u32,
    pub decision: Decision,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextStep {
    /// Fetch the voter list, check it against the round, find the wallet's entries.
    LoadVoterList,
    /// Prove a vote for every entry and decided question that has none yet.
    ProveVotes,
    /// Hand a signed batch to the server.
    SubmitBatch { batch_id: i64 },
    /// Find out what became of a batch that was handed over without an answer coming back.
    ConfirmBatch { batch_id: i64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoterListState {
    NotLoaded,
    Loaded,
    DoesNotMatchRound,
}

/// One of the wallet's entries on the voter list. The list says nothing about it but this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnedEntry {
    /// The entry's place in the list, counted from 0.
    pub entry_number: u32,
    pub address: Address,
}

/// What is left to do in a round, worked out from saved state alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundPlan {
    /// What the SDK can do now without the wallet, first things first.
    pub next_steps: Vec<NextStep>,
    pub voter_list: VoterListState,
    /// The wallet's entries on the voter list, in the list's order.
    pub owned_entries: Vec<OwnedEntry>,
    /// Questions with neither a choice nor a skip. Nothing is sent while any is open.
    pub open_questions: Vec<u32>,
    /// Proven batches the wallet has not signed yet.
    pub batches_awaiting_signatures: Vec<i64>,
    /// Batches the server refused for good.
    pub refused_batches: Vec<(i64, Refusal)>,
    /// Votes the server has counted.
    pub counted_votes: usize,
    /// Votes decided on that the server has not counted yet.
    pub owed_votes: usize,
}

/// The plan, and the decided votes that no batch holds yet.
pub(crate) fn plan_round(
    store: &RoundStore<'_>,
    round: &Round,
) -> Result<(RoundPlan, Vec<Choice>), StorageError> {
    let voter_list = match store.voter_list_status()? {
        VoterListStatus::NotLoaded => VoterListState::NotLoaded,
        VoterListStatus::Loaded => VoterListState::Loaded,
        VoterListStatus::DoesNotMatchRound => VoterListState::DoesNotMatchRound,
    };
    let intents = store.intents()?;
    let question_numbers = 1..=round.questions().len() as u32;
    let open_questions: Vec<u32> = question_numbers
        .filter(|question_number| !intents.contains_key(question_number))
        .collect();
    let mut plan = RoundPlan {
        next_steps: Vec::new(),
        voter_list,
        owned_entries: Vec::new(),
        open_questions,
        batches_awaiting_signatures: Vec::new(),
        refused_batches: Vec::new(),
        counted_votes: 0,
        owed_votes: 0,
    };
    match voter_list {
        VoterListState::NotLoaded => plan.next_steps.push(NextStep::LoadVoterList),
        VoterListState::DoesNotMatchRound => {}
        VoterListState::Loaded => {
            let owned_voters = store.owned_voters()?;
            plan.owned_entries = owned_voters.iter().map(owned_entry).collect();
            let batches = store.batches()?;
            let unproven_votes = unproven_votes(&plan.owned_entries, &intents, &batches);
            add_batch_work(&mut plan, &batches);
            plan.owed_votes += unproven_votes.len();
            if !unproven_votes.is_empty() && plan.open_questions.is_empty() {
                plan.next_steps.push(NextStep::ProveVotes);
            }
            return Ok((plan, unproven_votes));
        }
    }
    Ok((plan, Vec::new()))
}

fn owned_entry(voter: &OwnedVoter) -> OwnedEntry {
    OwnedEntry {
        entry_number: voter.entry_number(),
        address: voter.address,
    }
}

fn add_batch_work(plan: &mut RoundPlan, batches: &[StoredBatch]) {
    let mut submissions = Vec::new();
    for batch in batches {
        let vote_count = batch.votes.len();
        match batch.stage {
            BatchStage::Proven => {
                plan.batches_awaiting_signatures.push(batch.batch_id);
                plan.owed_votes += vote_count;
            }
            BatchStage::Signed => {
                submissions.push(NextStep::SubmitBatch {
                    batch_id: batch.batch_id,
                });
                plan.owed_votes += vote_count;
            }
            BatchStage::Sending => {
                plan.next_steps.push(NextStep::ConfirmBatch {
                    batch_id: batch.batch_id,
                });
                plan.owed_votes += vote_count;
            }
            BatchStage::Counted => plan.counted_votes += vote_count,
            BatchStage::Refused => {
                let refusal = batch.refusal.unwrap_or(Refusal::Invalid);
                plan.refused_batches.push((batch.batch_id, refusal));
            }
        }
    }
    plan.next_steps.extend(submissions);
}

fn unproven_votes(
    owned_entries: &[OwnedEntry],
    intents: &BTreeMap<u32, Decision>,
    batches: &[StoredBatch],
) -> Vec<Choice> {
    let mut unproven_votes = Vec::new();
    for (question_number, decision) in intents {
        let Decision::Choice(option_index) = decision else {
            continue;
        };
        for OwnedEntry { entry_number, .. } in owned_entries {
            let holds_this_vote = |batch: &StoredBatch| {
                let mut votes = batch.votes.iter();
                votes.any(|vote| {
                    vote.entry_number == *entry_number && vote.question_number == *question_number
                })
            };
            if !batches.iter().any(holds_this_vote) {
                unproven_votes.push(Choice {
                    entry_number: *entry_number,
                    question_number: *question_number,
                    option_index: *option_index,
                });
            }
        }
    }
    unproven_votes
}
