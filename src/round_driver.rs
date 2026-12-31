use std::sync::atomic::{AtomicBool, Ordering};

use crate::{
    round_executor::{RoundExecutor, VotingError},
    round_plan::{NextStep, RoundPlan, VoterListState},
    voting_server::{Refusal, ServerUnreachable, VotingServer},
};

#[derive(Debug)]
#[non_exhaustive]
pub enum RoundQuiescence {
    NoWorkLeft,
    NoEligibleEntries,
    NeedsBallot { open_questions: Vec<u32> },
    NeedsSignatures { ballots: Vec<i64> },
    ListDoesNotMatchRound,
    RoundEnded,
    ChainTerminal { ballots: Vec<(i64, Refusal)> },
    ServerUnreachable,
    Cancelled,
    Failed(VotingError),
}

impl From<ServerUnreachable> for RoundQuiescence {
    fn from(_: ServerUnreachable) -> Self {
        Self::ServerUnreachable
    }
}

impl<E: Into<VotingError>> From<E> for RoundQuiescence {
    fn from(error: E) -> Self {
        Self::Failed(error.into())
    }
}

impl<S: VotingServer> RoundExecutor<S> {
    pub async fn run(
        &self,
        now_seconds: impl Fn() -> u64,
        cancel: &AtomicBool,
        on_step: impl Fn(NextStep),
    ) -> RoundQuiescence {
        loop {
            if cancel.load(Ordering::SeqCst) {
                return RoundQuiescence::Cancelled;
            }
            let plan = match self.plan() {
                Ok(plan) => plan,
                Err(error) => return RoundQuiescence::Failed(error),
            };
            let Some(&step) = plan.next_steps.first() else {
                return quiescence_of(plan);
            };
            on_step(step);
            if let Err(quiescence) = self.run_step(step, now_seconds()).await {
                return quiescence;
            }
        }
    }
}

fn quiescence_of(plan: RoundPlan) -> RoundQuiescence {
    if plan.voter_list == VoterListState::DoesNotMatchRound {
        return RoundQuiescence::ListDoesNotMatchRound;
    }
    if plan.owned_entries.is_empty() {
        return RoundQuiescence::NoEligibleEntries;
    }
    let is_round_ended = |(_, refusal): &(i64, Refusal)| *refusal == Refusal::RoundEnded;
    if !plan.refused_ballots.is_empty() && plan.refused_ballots.iter().all(is_round_ended) {
        return RoundQuiescence::RoundEnded;
    }
    if !plan.ballots_awaiting_signatures.is_empty() {
        return RoundQuiescence::NeedsSignatures {
            ballots: plan.ballots_awaiting_signatures,
        };
    }
    if !plan.refused_ballots.is_empty() {
        return RoundQuiescence::ChainTerminal {
            ballots: plan.refused_ballots,
        };
    }
    if !plan.open_questions.is_empty() {
        return RoundQuiescence::NeedsBallot {
            open_questions: plan.open_questions,
        };
    }
    RoundQuiescence::NoWorkLeft
}
