use std::{fmt, sync::Arc};

use crate::backend::orchard::keys::FullViewingKey;
use crate::backend::pasta_curves::pallas;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zns_voter_list::{Network, VoterTree};
use zns_voting_circuit::{elgamal::EaPk, name_vote::NameVoteProvingKey, poll::Round};

use crate::{
    eligibility::{owned_voters, OwnedVoter},
    round_plan::{plan_round, BallotIntent, Decision, NextStep, RoundPlan},
    storage::{BallotStage, RoundStore, StorageError, VotingDb},
    vote::{ProvenBallot, SigningRequest, VoteError},
    voting_server::{Refusal, ServerUnreachable, Submission, VotingServer},
};

/// What an executor is bound to for its whole life: one account in one round.
#[derive(Clone, Debug)]
pub struct RoundBinding {
    /// The wallet's own name for the account. Saved state is kept apart by it.
    pub account_id: String,
    pub network: Network,
    /// The round, as the wallet read and authenticated it.
    pub round: Round,
    /// The key the round's votes are encrypted to. The wallet authenticates it as it does the
    /// round: a vote encrypted to another key can be read by whoever made that key.
    pub ea_pk: EaPk,
    pub viewing_key: FullViewingKey,
}

/// What can change while a round runs. Read again before every step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoundHostContext {
    /// Seconds since 1970.
    pub now_seconds: u64,
}

/// What the wallet signs for one proven ballot.
#[derive(Clone, Debug)]
pub struct BallotSigningRequest {
    pub ballot_id: i64,
    pub request: SigningRequest,
}

#[derive(Debug)]
pub(crate) enum StepOutcome {
    Done,
    RoundEnded,
    ServerUnreachable,
    Failed(VotingError),
}

/// Does one step of a round for one account. [`RoundDriver`](crate::round_driver::RoundDriver)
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
    ) -> Result<Self, VotingError> {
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

    pub fn binding(&self) -> &RoundBinding {
        &self.binding
    }

    pub fn server(&self) -> &S {
        &self.server
    }

    fn store(&self) -> RoundStore<'_> {
        RoundStore {
            db: &self.database,
            round_id: self.round_id,
            account_id: &self.binding.account_id,
        }
    }

    /// What is left to do, from saved state alone.
    pub fn plan(&self) -> Result<RoundPlan, VotingError> {
        Ok(plan_round(&self.store(), &self.binding.round)?)
    }

    /// Saves all the decisions or none, and returns the new plan.
    ///
    /// A decision can change until one of the account's ballots has been handed to the server.
    pub fn set_ballot_intents(&self, intents: &[BallotIntent]) -> Result<RoundPlan, VotingError> {
        let round = &self.binding.round;
        let mut decisions = Vec::new();
        for intent in intents {
            let option_index = match intent.decision {
                Decision::Choice(option_index) => option_index,
                Decision::Skipped => 0,
            };
            round
                .check_answer(intent.question_number, option_index)
                .map_err(|_| VotingError::NoSuchAnswer)?;
            decisions.push((intent.question_number, intent.decision));
        }
        self.store().save_intents(&decisions)?;
        self.plan()
    }

    /// What the wallet must sign: one request for each proven ballot.
    pub fn signing_requests(&self) -> Result<Vec<BallotSigningRequest>, VotingError> {
        let mut signing_requests = Vec::new();
        for ballot_id in self.plan()?.ballots_awaiting_signatures {
            signing_requests.push(BallotSigningRequest {
                ballot_id,
                request: self.proven_ballot(ballot_id)?.signing_request(),
            });
        }
        Ok(signing_requests)
    }

    /// Takes signatures by ballot, checks them and saves all the signed ballots or none.
    ///
    /// They need not cover every waiting ballot. A signed ballot is sent without the others.
    pub fn provide_signatures(
        &self,
        signatures: &[(i64, [u8; 64])],
    ) -> Result<RoundPlan, VotingError> {
        let awaiting_signatures = self.plan()?.ballots_awaiting_signatures;
        let mut signed_ballots = Vec::new();
        for (ballot_id, signature) in signatures {
            if !awaiting_signatures.contains(ballot_id) {
                return Err(VotingError::NoSuchBallotAwaitingSignature);
            }
            let ballot = self.proven_ballot(*ballot_id)?.into_ballot(*signature)?;
            signed_ballots.push((*ballot_id, ballot.to_bytes()));
        }
        self.store().save_signed_ballots(&signed_ballots)?;
        self.plan()
    }

    fn proven_ballot(&self, ballot_id: i64) -> Result<ProvenBallot, VotingError> {
        let bytes = self.store().proven_ballot(ballot_id)?;
        let bytes = bytes.ok_or(StorageError::Corrupt)?;
        Ok(ProvenBallot::from_bytes(&bytes).ok_or(StorageError::Corrupt)?)
    }

    pub(crate) async fn run_step(&self, step: NextStep, host: RoundHostContext) -> StepOutcome {
        let outcome = match step {
            NextStep::LoadVoterList => self.load_voter_list().await,
            NextStep::ProveBallot { entry_number } => self.prove_ballot(entry_number, host),
            NextStep::SubmitBallot { ballot_id } => self.submit_ballot(ballot_id, host).await,
            NextStep::ConfirmBallot { ballot_id } => self.confirm_ballot(ballot_id, host).await,
        };
        outcome.unwrap_or_else(|failure| match failure {
            StepFailure::ServerUnreachable => StepOutcome::ServerUnreachable,
            StepFailure::Voting(error) => StepOutcome::Failed(error),
        })
    }

    async fn load_voter_list(&self) -> Result<StepOutcome, StepFailure> {
        let unified_addresses = self.server.voter_list(self.round_id).await?;
        let owned_voters = self.owned_voters_on(&unified_addresses);
        self.store()
            .save_voter_list_outcome(owned_voters.as_deref())?;
        Ok(StepOutcome::Done)
    }

    /// The wallet's entries, or nothing if the list is not the one the round was made for.
    fn owned_voters_on(&self, unified_addresses: &[String]) -> Option<Vec<OwnedVoter>> {
        let voter_tree = VoterTree::new(self.binding.network, unified_addresses).ok()?;
        if voter_tree.root() != self.binding.round.setup().voter_list_root {
            return None;
        }
        Some(owned_voters(&self.binding.viewing_key, &voter_tree))
    }

    fn has_ended(&self, host: RoundHostContext) -> bool {
        host.now_seconds >= self.binding.round.setup().end_time
    }

    fn prove_ballot(
        &self,
        entry_number: u32,
        host: RoundHostContext,
    ) -> Result<StepOutcome, StepFailure> {
        if self.has_ended(host) {
            return Ok(StepOutcome::RoundEnded);
        }
        let store = self.store();
        let intents = store.intents()?;
        let question_numbers = 1..=self.binding.round.questions().len() as u32;
        let answers: Option<Vec<Option<u32>>> = question_numbers
            .map(|question_number| match intents.get(&question_number)? {
                Decision::Choice(option_index) => Some(Some(*option_index)),
                Decision::Skipped => Some(None),
            })
            .collect();
        let Some(answers) = answers else {
            return Ok(StepOutcome::Done);
        };
        let proven_ballot = ProvenBallot::prove(
            &self.binding.viewing_key,
            &store.owned_voters()?,
            &self.binding.round,
            &self.binding.ea_pk,
            entry_number,
            &answers,
            &self.proving_key,
            UnwrapErr(SysRng),
        )
        .map_err(VotingError::Vote)?;
        let first_nullifier = proven_ballot.nullifiers()[0];
        store.save_proven_ballot(&proven_ballot.to_bytes(), entry_number, first_nullifier)?;
        Ok(StepOutcome::Done)
    }

    async fn submit_ballot(
        &self,
        ballot_id: i64,
        host: RoundHostContext,
    ) -> Result<StepOutcome, StepFailure> {
        if self.has_ended(host) {
            return Ok(StepOutcome::RoundEnded);
        }
        let store = self.store();
        let signed_ballot = store
            .signed_ballot(ballot_id)?
            .ok_or(StorageError::Corrupt)?;
        store.save_stage(ballot_id, BallotStage::Sending, None)?;
        let submission = self.server.submit_ballot(&signed_ballot).await?;
        let (stage, refusal) = match submission {
            Submission::Counted => (BallotStage::Counted, None),
            Submission::Refused(refusal) => (BallotStage::Refused, Some(refusal)),
        };
        self.store().save_stage(ballot_id, stage, refusal)?;
        Ok(match refusal {
            Some(Refusal::RoundEnded) => StepOutcome::RoundEnded,
            _ => StepOutcome::Done,
        })
    }

    /// A ballot was handed over and no answer was saved. A server counts all of a ballot's votes
    /// or none, so if it counted the first, that is the answer. If not, it is safe to hand over again: a second copy would only be refused.
    async fn confirm_ballot(
        &self,
        ballot_id: i64,
        host: RoundHostContext,
    ) -> Result<StepOutcome, StepFailure> {
        let ballots = self.store().ballots()?;
        let ballot = ballots.iter().find(|ballot| ballot.ballot_id == ballot_id);
        let nullifier = ballot.ok_or(StorageError::Corrupt)?.first_nullifier;
        if self.server.is_counted(self.round_id, nullifier).await? {
            self.store()
                .save_stage(ballot_id, BallotStage::Counted, None)?;
            return Ok(StepOutcome::Done);
        }
        self.submit_ballot(ballot_id, host).await
    }
}

impl<S> fmt::Debug for RoundExecutor<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "RoundExecutor({})", self.binding.account_id)
    }
}

enum StepFailure {
    ServerUnreachable,
    Voting(VotingError),
}

impl From<ServerUnreachable> for StepFailure {
    fn from(_: ServerUnreachable) -> Self {
        Self::ServerUnreachable
    }
}

impl<E: Into<VotingError>> From<E> for StepFailure {
    fn from(error: E) -> Self {
        Self::Voting(error.into())
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum VotingError {
    Storage(StorageError),
    Vote(VoteError),
    /// The round has no such question, or the question no such option.
    NoSuchAnswer,
    NoSuchBallotAwaitingSignature,
}

impl From<StorageError> for VotingError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<VoteError> for VotingError {
    fn from(error: VoteError) -> Self {
        Self::Vote(error)
    }
}

impl fmt::Display for VotingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => error.fmt(formatter),
            Self::Vote(error) => error.fmt(formatter),
            Self::NoSuchAnswer => formatter.write_str("the round has no such question or option"),
            Self::NoSuchBallotAwaitingSignature => {
                formatter.write_str("no ballot with that number is waiting for a signature")
            }
        }
    }
}

impl std::error::Error for VotingError {}
