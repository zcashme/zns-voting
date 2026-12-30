use std::collections::BTreeMap;

use zns_voting_circuit::poll::Round;

use crate::{
    backend::orchard::Address,
    eligibility::OwnedVoter,
    storage::{BallotStage, RoundStore, StorageError, StoredBallot, VoterListStatus},
    voting_server::Refusal,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Choice(u32),
    Skipped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BallotIntent {
    pub question_number: u32,
    pub decision: Decision,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextStep {
    LoadVoterList,
    ProveBallot { entry_number: u32 },
    SubmitBallot { ballot_id: i64 },
    ConfirmBallot { ballot_id: i64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoterListState {
    NotLoaded,
    Loaded,
    DoesNotMatchRound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnedEntry {
    pub entry_number: u32,
    pub address: Address,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundPlan {
    pub next_steps: Vec<NextStep>,
    pub voter_list: VoterListState,
    pub owned_entries: Vec<OwnedEntry>,
    pub open_questions: Vec<u32>,
    pub ballots_awaiting_signatures: Vec<i64>,
    pub refused_ballots: Vec<(i64, Refusal)>,
    pub counted_ballots: usize,
    pub owed_ballots: usize,
}

pub(crate) fn plan_round(store: &RoundStore<'_>, round: &Round) -> Result<RoundPlan, StorageError> {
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
        ballots_awaiting_signatures: Vec::new(),
        refused_ballots: Vec::new(),
        counted_ballots: 0,
        owed_ballots: 0,
    };
    match voter_list {
        VoterListState::NotLoaded => plan.next_steps.push(NextStep::LoadVoterList),
        VoterListState::DoesNotMatchRound => {}
        VoterListState::Loaded => {
            let owned_voters = store.owned_voters()?;
            plan.owned_entries = owned_voters.iter().map(owned_entry).collect();
            let ballots = store.ballots()?;
            let proofs = missing_proofs(&plan.owned_entries, &intents, &ballots);
            add_ballot_work(&mut plan, &ballots);
            plan.owed_ballots += proofs.len();
            if plan.open_questions.is_empty() {
                plan.next_steps.extend(proofs);
            }
        }
    }
    Ok(plan)
}

fn owned_entry(voter: &OwnedVoter) -> OwnedEntry {
    OwnedEntry {
        entry_number: voter.entry_number(),
        address: voter.address,
    }
}

fn add_ballot_work(plan: &mut RoundPlan, ballots: &[StoredBallot]) {
    let mut submissions = Vec::new();
    for ballot in ballots {
        let ballot_id = ballot.ballot_id;
        match ballot.stage {
            BallotStage::Proven => {
                plan.ballots_awaiting_signatures.push(ballot_id);
                plan.owed_ballots += 1;
            }
            BallotStage::Signed => {
                submissions.push(NextStep::SubmitBallot { ballot_id });
                plan.owed_ballots += 1;
            }
            BallotStage::Sending => {
                plan.next_steps.push(NextStep::ConfirmBallot { ballot_id });
                plan.owed_ballots += 1;
            }
            BallotStage::Counted => plan.counted_ballots += 1,
            BallotStage::Refused => {
                let refusal = ballot.refusal.unwrap_or(Refusal::Invalid);
                plan.refused_ballots.push((ballot_id, refusal));
            }
        }
    }
    plan.next_steps.extend(submissions);
}

fn missing_proofs(
    owned_entries: &[OwnedEntry],
    intents: &BTreeMap<u32, Decision>,
    ballots: &[StoredBallot],
) -> Vec<NextStep> {
    let is_choice = |decision: &Decision| matches!(decision, Decision::Choice(_));
    if !intents.values().any(is_choice) {
        return Vec::new();
    }
    let has_no_ballot = |entry: &&OwnedEntry| {
        let is_its_ballot = |ballot: &StoredBallot| ballot.entry_number == entry.entry_number;
        !ballots.iter().any(is_its_ballot)
    };
    let entries = owned_entries.iter().filter(has_no_ballot);
    entries
        .map(|&OwnedEntry { entry_number, .. }| NextStep::ProveBallot { entry_number })
        .collect()
}
