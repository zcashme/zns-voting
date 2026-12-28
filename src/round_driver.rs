use crate::{
    round_executor::{RoundExecutor, StepError, StepOutcome},
    round_plan::{NextStep, RoundPlan, VoterListState},
    voting_server::{Refusal, VotingServer},
};

/// Why a run stopped. Each is something the wallet can act on.
#[derive(Debug)]
#[non_exhaustive]
pub enum RoundQuiescence {
    /// Every decided vote has been counted.
    NoWorkLeft,
    /// The voter list does not have the name at any of the account's addresses.
    NoEligibleNames,
    /// Nothing is sent until these questions have a choice or a skip.
    NeedsBallot,
    /// The wallet signs these batches, hands the signatures over, and runs again.
    NeedsSignatures,
    /// The server's voter list does not give the round's root. Nothing was proven or sent.
    ListDoesNotMatchRound,
    /// The round is over. Nothing more can be sent.
    RoundEnded,
    /// The server refused these batches for good.
    ChainTerminal,
    /// The server did not answer. Running again later carries on from here.
    ServerUnreachable,
    /// The run did as many steps as it may and more are left.
    TooManySteps,
    /// A step failed. Saved state is as the last finished step left it.
    Failed(StepError),
}

#[derive(Debug)]
pub struct RoundRunReport {
    pub quiescence: RoundQuiescence,
    /// The steps this run finished, in order.
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests look"))]
    pub finished_steps: Vec<NextStep>,
}

/// Steps one run may start. A safety net, not a schedule.
pub const MAX_STEPS: usize = 64;

/// Plans from saved state, does the first step, saves, and plans again, until a plan has nothing
/// the SDK can do alone. Never fails: every ending is a [`RoundQuiescence`].
///
/// `now_seconds` is asked before every step, because a run can outlast the round.
pub async fn run_round<S: VotingServer>(
    executor: &RoundExecutor<S>,
    max_steps: usize,
    now_seconds: &(dyn Fn() -> u64 + Send + Sync),
) -> RoundRunReport {
    let mut finished_steps = Vec::new();
    let quiescence = loop {
        let plan = match executor.plan() {
            Ok(plan) => plan,
            Err(error) => break RoundQuiescence::Failed(error),
        };
        let Some(step) = plan.next_steps.first().copied() else {
            break quiescence_of(&plan);
        };
        if finished_steps.len() == max_steps {
            break RoundQuiescence::TooManySteps;
        }
        match executor.run_step(step, now_seconds()).await {
            StepOutcome::Done => {}
            StepOutcome::RoundEnded => break RoundQuiescence::RoundEnded,
            StepOutcome::ServerUnreachable => break RoundQuiescence::ServerUnreachable,
            StepOutcome::Failed(error) => break RoundQuiescence::Failed(error),
        }
        finished_steps.push(step);
    };
    RoundRunReport {
        quiescence,
        finished_steps,
    }
}

/// Why a plan with no step left stops. What the wallet must hear first comes first.
fn quiescence_of(plan: &RoundPlan) -> RoundQuiescence {
    if plan.voter_list == VoterListState::DoesNotMatchRound {
        return RoundQuiescence::ListDoesNotMatchRound;
    }
    if !plan.is_eligible {
        return RoundQuiescence::NoEligibleNames;
    }
    if !plan.refused_batches.is_empty() {
        let round_ended = |(_, refusal): &(i64, Refusal)| *refusal == Refusal::RoundEnded;
        if plan.refused_batches.iter().all(round_ended) {
            return RoundQuiescence::RoundEnded;
        }
        return RoundQuiescence::ChainTerminal;
    }
    if !plan.batches_awaiting_signatures.is_empty() {
        return RoundQuiescence::NeedsSignatures;
    }
    if !plan.open_questions.is_empty() {
        return RoundQuiescence::NeedsBallot;
    }
    RoundQuiescence::NoWorkLeft
}
