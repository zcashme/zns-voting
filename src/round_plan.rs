use std::collections::BTreeMap;

use zns_voting_circuit::poll::Round;

use crate::{
    backend::orchard::Address,
    eligibility::OwnedVoter,
    storage::{BallotStage, RoundStore, StorageError, StoredBallot, VoterListStatus},
    voting_server::Refusal,
};

/// The voter's decision for one question. A skip can become a choice, and a choice another one,
/// until one of the account's ballots has been handed to the server. A ballot holds every
/// answer, and a skipped question gets a vote for no option.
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
    /// Prove one entry's vote on every question.
    ProveBallot { entry_number: u32 },
    /// Hand a signed ballot to the server.
    SubmitBallot { ballot_id: i64 },
    /// Find out what became of a ballot that was handed over without an answer coming back.
    ConfirmBallot { ballot_id: i64 },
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
    /// Questions with neither a choice nor a skip. Nothing is proven while any is open.
    pub open_questions: Vec<u32>,
    /// Proven ballots the wallet has not signed yet.
    pub ballots_awaiting_signatures: Vec<i64>,
    /// Ballots the server refused for good.
    pub refused_ballots: Vec<(i64, Refusal)>,
    /// Ballots the server has counted. Each holds one entry's vote on every question.
    pub counted_ballots: usize,
    /// Ballots decided on that the server has not counted yet.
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

/// A step for every entry that has no ballot yet. A wallet that skips every question sends
/// nothing.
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
