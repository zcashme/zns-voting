use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use crate::{
    round_executor::{RoundExecutor, RoundHostContext, StepOutcome, VotingError},
    round_plan::{NextStep, RoundPlan, VoterListState},
    voting_server::{Refusal, VotingServer},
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
    PassBudgetExhausted,
    Failed(VotingError),
}

#[derive(Debug)]
pub struct RoundRunReport {
    pub quiescence: RoundQuiescence,
    pub plan: Option<RoundPlan>,
    pub finished_steps: Vec<NextStep>,
}

#[derive(Clone, Copy, Debug)]
pub struct RoundDrivePolicy {
    pub max_dispatches: usize,
}

impl Default for RoundDrivePolicy {
    fn default() -> Self {
        Self {
            max_dispatches: 10_000,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct RunControl {
    is_cancelled: Arc<AtomicBool>,
}

impl RunControl {
    pub fn cancel(&self) {
        self.is_cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.is_cancelled.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundDriveEvent {
    StepStarted(NextStep),
    StepFinished(NextStep),
}

pub trait RoundDriveReporter: Send + Sync {
    fn report(&self, event: RoundDriveEvent);
}

impl<F: Fn(RoundDriveEvent) + Send + Sync> RoundDriveReporter for F {
    fn report(&self, event: RoundDriveEvent) {
        self(event)
    }
}

pub trait RoundHostSource: Send + Sync {
    fn host_context(&self) -> RoundHostContext;
}

impl<F: Fn() -> RoundHostContext + Send + Sync> RoundHostSource for F {
    fn host_context(&self) -> RoundHostContext {
        self()
    }
}

#[derive(Debug)]
pub struct RoundDriver<'executor, S> {
    executor: &'executor RoundExecutor<S>,
    policy: RoundDrivePolicy,
}

impl<'executor, S: VotingServer> RoundDriver<'executor, S> {
    pub fn new(executor: &'executor RoundExecutor<S>) -> Self {
        Self {
            executor,
            policy: RoundDrivePolicy::default(),
        }
    }

    pub fn with_policy(mut self, policy: RoundDrivePolicy) -> Self {
        self.policy = policy;
        self
    }

    pub async fn run(
        &self,
        host: &dyn RoundHostSource,
        control: &RunControl,
        events: &dyn RoundDriveReporter,
    ) -> RoundRunReport {
        let mut report = RoundRunReport {
            quiescence: RoundQuiescence::Cancelled,
            plan: None,
            finished_steps: Vec::new(),
        };
        let mut dispatch_count = 0;
        report.quiescence = loop {
            if control.is_cancelled() {
                break RoundQuiescence::Cancelled;
            }
            let plan = match self.executor.plan() {
                Ok(plan) => plan,
                Err(error) => break RoundQuiescence::Failed(error),
            };
            let next_step = plan.next_steps.first().copied();
            let quiescence = quiescence_of(&plan);
            report.plan = Some(plan);
            let Some(step) = next_step else {
                break quiescence;
            };
            if dispatch_count == self.policy.max_dispatches {
                break RoundQuiescence::PassBudgetExhausted;
            }
            dispatch_count += 1;
            events.report(RoundDriveEvent::StepStarted(step));
            match self.executor.run_step(step, host.host_context()).await {
                StepOutcome::Done => {}
                StepOutcome::RoundEnded => break RoundQuiescence::RoundEnded,
                StepOutcome::ServerUnreachable => break RoundQuiescence::ServerUnreachable,
                StepOutcome::Failed(error) => break RoundQuiescence::Failed(error),
            }
            report.finished_steps.push(step);
            events.report(RoundDriveEvent::StepFinished(step));
        };
        if let Ok(plan) = self.executor.plan() {
            report.plan = Some(plan);
        }
        report
    }
}

fn quiescence_of(plan: &RoundPlan) -> RoundQuiescence {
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
            ballots: plan.ballots_awaiting_signatures.clone(),
        };
    }
    if !plan.refused_ballots.is_empty() {
        return RoundQuiescence::ChainTerminal {
            ballots: plan.refused_ballots.clone(),
        };
    }
    if !plan.open_questions.is_empty() {
        return RoundQuiescence::NeedsBallot {
            open_questions: plan.open_questions.clone(),
        };
    }
    RoundQuiescence::NoWorkLeft
}
