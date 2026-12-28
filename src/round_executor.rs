use std::{fmt, sync::Arc};

use crate::backend::orchard::keys::FullViewingKey;
use crate::backend::pasta_curves::pallas;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zns_voter_list::{Network, RegistrySnapshot, VoterTree};
use zns_voting_circuit::{name_vote::NameVoteProvingKey, poll::Round};

use crate::{
    eligibility::owned_voters,
    round_plan::{plan_round, BallotIntent, Decision, NextStep, RoundPlan, UnprovenVote},
    storage::{BatchStage, BatchVote, RoundStore, StorageError, StoredBatch, VotingDb},
    vote::{Choice, ProvenVotes, SigningRequest, VoteError},
    voting_server::{Refusal, ServerUnreachable, Submission, VotingServer},
};

/// What an executor is bound to for its whole life: one name in one round.
#[derive(Clone, Debug)]
pub struct RoundBinding {
    /// The wallet's own name for the account. Saved state is kept apart by it.
    pub account_id: String,
    /// The name that votes, without `.zec`.
    pub voter_name: String,
    pub network: Network,
    /// The round, as the wallet read and authenticated it.
    pub round: Round,
    pub viewing_key: FullViewingKey,
}

/// What the wallet signs for one proven batch. One signature per request, in their order.
#[derive(Clone, Debug)]
pub struct BatchSigningRequest {
    pub batch_id: i64,
    pub requests: Vec<SigningRequest>,
}

#[derive(Debug)]
pub(crate) enum StepOutcome {
    Done,
    RoundEnded,
    ServerUnreachable,
    Failed(StepError),
}

/// Does one step of a round for one name. [`RoundDriver`](crate::round_driver::RoundDriver)
/// decides which.
pub struct RoundExecutor<S> {
    database: Arc<VotingDb>,
    server: S,
    binding: RoundBinding,
    round_id: pallas::Base,
    proving_key: Arc<NameVoteProvingKey>,
}

impl<S: VotingServer> RoundExecutor<S> {
    pub fn new(
        database: Arc<VotingDb>,
        server: S,
        binding: RoundBinding,
        proving_key: Arc<NameVoteProvingKey>,
    ) -> Result<Self, StepError> {
        let executor = Self {
            database,
            server,
            round_id: binding.round.id(),
            binding,
            proving_key,
        };
        let viewing_key = executor.binding.viewing_key.to_bytes();
        executor.store().bind_viewing_key(&viewing_key)?;
        Ok(executor)
    }

    fn store(&self) -> RoundStore<'_> {
        RoundStore {
            db: &self.database,
            round_id: self.round_id,
            account_id: &self.binding.account_id,
            voter_name: &self.binding.voter_name,
        }
    }

    /// What is left to do, from saved state alone.
    pub fn plan(&self) -> Result<RoundPlan, StepError> {
        Ok(self.plan_with_unproven_votes()?.0)
    }

    fn plan_with_unproven_votes(&self) -> Result<(RoundPlan, Vec<UnprovenVote>), StepError> {
        Ok(plan_round(&self.store(), &self.binding.round)?)
    }

    /// Saves all the decisions or none, and returns the new plan.
    ///
    /// A decision can change until a vote for its question has been handed to the server.
    pub fn set_ballot_intents(&self, intents: &[BallotIntent]) -> Result<RoundPlan, StepError> {
        let round = &self.binding.round;
        let mut decisions = Vec::new();
        for intent in intents {
            let option_index = match intent.decision {
                Decision::Choice(option_index) => option_index,
                Decision::Skipped => 0,
            };
            round
                .check_answer(intent.question_number, option_index)
                .map_err(|_| StepError::NoSuchAnswer)?;
            decisions.push((intent.question_number, intent.decision));
        }
        self.store().save_intents(&decisions)?;
        self.plan()
    }

    /// The server's refusal of a vote on any of these questions.
    pub fn refusal_of(&self, question_numbers: &[u32]) -> Result<Option<Refusal>, StepError> {
        let batches = self.store().batches()?;
        let is_refused = |batch: &&StoredBatch| {
            let mut votes = batch.votes.iter();
            batch.stage == BatchStage::Refused
                && votes.any(|vote| question_numbers.contains(&vote.question_number))
        };
        let refused = batches.iter().find(is_refused);
        Ok(refused.map(|batch| batch.refusal.unwrap_or(Refusal::Invalid)))
    }

    /// What the wallet must sign before anything more can be sent.
    pub fn signing_requests(&self) -> Result<Vec<BatchSigningRequest>, StepError> {
        let store = self.store();
        let mut signing_requests = Vec::new();
        for batch_id in self.plan()?.batches_awaiting_signatures {
            let proven_votes = self.proven_votes(&store, batch_id)?;
            signing_requests.push(BatchSigningRequest {
                batch_id,
                requests: proven_votes.signing_requests(),
            });
        }
        Ok(signing_requests)
    }

    /// Takes the signatures for one batch, checks them and saves the signed batch.
    pub fn provide_signatures(
        &self,
        batch_id: i64,
        signatures: &[[u8; 64]],
    ) -> Result<RoundPlan, StepError> {
        let store = self.store();
        if !self.plan()?.batches_awaiting_signatures.contains(&batch_id) {
            return Err(StepError::NoSuchBatchAwaitingSignatures);
        }
        let proven_votes = self.proven_votes(&store, batch_id)?;
        let signed_batch = proven_votes.into_batch(signatures)?;
        store.save_signed_batch(batch_id, &signed_batch.to_bytes())?;
        self.plan()
    }

    fn proven_votes(
        &self,
        store: &RoundStore<'_>,
        batch_id: i64,
    ) -> Result<ProvenVotes, StepError> {
        let bytes = store.proven_votes(batch_id)?.ok_or(StorageError::Corrupt)?;
        Ok(ProvenVotes::from_bytes(&bytes).ok_or(StorageError::Corrupt)?)
    }

    pub(crate) async fn run_step(&self, step: NextStep, now_seconds: u64) -> StepOutcome {
        let outcome = match step {
            NextStep::LoadVoterList => self.load_voter_list().await,
            NextStep::ProveVotes => self.prove_votes(now_seconds),
            NextStep::SubmitBatch { batch_id } => self.submit_batch(batch_id, now_seconds).await,
            NextStep::ConfirmBatch { batch_id } => self.confirm_batch(batch_id, now_seconds).await,
        };
        outcome.unwrap_or_else(|failure| match failure {
            StepFailure::ServerUnreachable => StepOutcome::ServerUnreachable,
            StepFailure::Voting(error) => StepOutcome::Failed(error),
        })
    }

    async fn load_voter_list(&self) -> Result<StepOutcome, StepFailure> {
        let registrations = self.server.voter_list(self.round_id).await?;
        let owned_voters = self.owned_voters_on(registrations);
        self.store()
            .save_voter_list_outcome(owned_voters.as_deref())?;
        Ok(StepOutcome::Done)
    }

    /// The wallet's names, or nothing if the list is not the one the round was made for.
    fn owned_voters_on(
        &self,
        registrations: Vec<(String, String)>,
    ) -> Option<Vec<crate::eligibility::OwnedVoter>> {
        let snapshot = RegistrySnapshot::new(self.binding.network, registrations).ok()?;
        let voter_tree = VoterTree::new(&snapshot).ok()?;
        if voter_tree.root() != self.binding.round.setup().voter_list_root {
            return None;
        }
        Some(owned_voters(&self.binding.viewing_key, &voter_tree))
    }

    fn has_ended(&self, now_seconds: u64) -> bool {
        now_seconds >= self.binding.round.setup().end_time
    }

    fn prove_votes(&self, now_seconds: u64) -> Result<StepOutcome, StepFailure> {
        if self.has_ended(now_seconds) {
            return Ok(StepOutcome::RoundEnded);
        }
        let store = self.store();
        let (_, unproven_votes) = self.plan_with_unproven_votes()?;
        let owned_voters = store.owned_voters()?;
        let choices: Vec<_> = unproven_votes
            .iter()
            .map(|vote| Choice {
                name: &self.binding.voter_name,
                question_number: vote.question_number,
                option_index: vote.option_index,
            })
            .collect();
        let proven_votes = ProvenVotes::prove(
            &self.binding.viewing_key,
            &owned_voters,
            &self.binding.round,
            &choices,
            &self.proving_key,
            UnwrapErr(SysRng),
        )
        .map_err(StepError::Vote)?;
        let batch_votes: Vec<_> = choices
            .iter()
            .zip(proven_votes.nullifiers())
            .map(|(choice, nullifier)| BatchVote {
                name: choice.name.into(),
                question_number: choice.question_number,
                option_index: choice.option_index,
                nullifier,
            })
            .collect();
        store.save_proven_batch(&proven_votes.to_bytes(), &batch_votes)?;
        Ok(StepOutcome::Done)
    }

    async fn submit_batch(
        &self,
        batch_id: i64,
        now_seconds: u64,
    ) -> Result<StepOutcome, StepFailure> {
        if self.has_ended(now_seconds) {
            return Ok(StepOutcome::RoundEnded);
        }
        let store = self.store();
        let signed_batch = store.signed_batch(batch_id)?.ok_or(StorageError::Corrupt)?;
        store.save_stage(batch_id, BatchStage::Sending, None)?;
        let submission = self.server.submit_batch(&signed_batch).await?;
        let (stage, refusal) = match submission {
            Submission::Counted => (BatchStage::Counted, None),
            Submission::Refused(refusal) => (BatchStage::Refused, Some(refusal)),
        };
        self.store().save_stage(batch_id, stage, refusal)?;
        Ok(match refusal {
            Some(Refusal::RoundEnded) => StepOutcome::RoundEnded,
            _ => StepOutcome::Done,
        })
    }

    /// A batch was handed over and no answer was saved. If the server counted it, that is the
    /// answer. If not, it is safe to hand over again: a second copy would only be refused.
    async fn confirm_batch(
        &self,
        batch_id: i64,
        now_seconds: u64,
    ) -> Result<StepOutcome, StepFailure> {
        let batches = self.store().batches()?;
        let batch = batches.iter().find(|batch| batch.batch_id == batch_id);
        let first_vote = batch.and_then(|batch| batch.votes.first());
        let nullifier = first_vote.ok_or(StorageError::Corrupt)?.nullifier;
        if self.server.is_counted(self.round_id, nullifier).await? {
            self.store()
                .save_stage(batch_id, BatchStage::Counted, None)?;
            return Ok(StepOutcome::Done);
        }
        self.submit_batch(batch_id, now_seconds).await
    }
}

impl<S> fmt::Debug for RoundExecutor<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RoundExecutor")
    }
}

enum StepFailure {
    ServerUnreachable,
    Voting(StepError),
}

impl From<ServerUnreachable> for StepFailure {
    fn from(_: ServerUnreachable) -> Self {
        Self::ServerUnreachable
    }
}

impl<E: Into<StepError>> From<E> for StepFailure {
    fn from(error: E) -> Self {
        Self::Voting(error.into())
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum StepError {
    Storage(StorageError),
    Vote(VoteError),
    /// The round has no such question, or the question no such option.
    NoSuchAnswer,
    NoSuchBatchAwaitingSignatures,
}

impl From<StorageError> for StepError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<VoteError> for StepError {
    fn from(error: VoteError) -> Self {
        Self::Vote(error)
    }
}

impl fmt::Display for StepError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => error.fmt(formatter),
            Self::Vote(error) => error.fmt(formatter),
            Self::NoSuchAnswer => formatter.write_str("the round has no such question or option"),
            Self::NoSuchBatchAwaitingSignatures => {
                formatter.write_str("no batch with that number is waiting for signatures")
            }
        }
    }
}

impl std::error::Error for StepError {}
