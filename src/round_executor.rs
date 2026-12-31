use std::{fmt, sync::Arc};

use crate::backend::orchard::keys::FullViewingKey;
use crate::backend::pasta_curves::pallas;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zns_voter_list::{Network, VoterTree};
use zns_voting_circuit::{elgamal::EaPk, name_vote::NameVoteProvingKey, poll::Round};

use crate::{
    eligibility::{owned_voters, OwnedVoter},
    round_auth::is_signed_by_any,
    round_driver::RoundQuiescence,
    round_plan::{plan_round, BallotIntent, Decision, NextStep, RoundPlan},
    storage::{BallotStage, RoundStore, StorageError, VotingDb},
    vote::{ProvenBallot, SigningRequest, VoteError},
    voting_server::{Refusal, Submission, VotingServer},
};

#[derive(Clone, Debug)]
pub struct RoundBinding {
    pub account_id: String,
    pub network: Network,
    pub round: Round,
    pub ea_pk: EaPk,
    pub viewing_key: FullViewingKey,
    pub signature: [u8; 64],
    pub trusted_keys: Vec<[u8; 32]>,
}

#[derive(Clone, Debug)]
pub struct BallotSigningRequest {
    pub ballot_id: i64,
    pub request: SigningRequest,
}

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
        let RoundBinding {
            round,
            ea_pk,
            signature,
            trusted_keys,
            ..
        } = &binding;
        if !is_signed_by_any(trusted_keys, round, ea_pk, signature) {
            return Err(VotingError::RoundNotSigned);
        }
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
        }
    }

    pub fn plan(&self) -> Result<RoundPlan, VotingError> {
        Ok(plan_round(&self.store(), &self.binding.round)?)
    }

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

    pub(crate) async fn run_step(
        &self,
        step: NextStep,
        now_seconds: u64,
    ) -> Result<(), RoundQuiescence> {
        match step {
            NextStep::LoadVoterList => self.load_voter_list().await,
            NextStep::ProveBallot { entry_number } => self.prove_ballot(entry_number, now_seconds),
            NextStep::SubmitBallot { ballot_id } => {
                self.submit_ballot(ballot_id, now_seconds).await
            }
            NextStep::ConfirmBallot { ballot_id } => {
                self.confirm_ballot(ballot_id, now_seconds).await
            }
        }
    }

    async fn load_voter_list(&self) -> Result<(), RoundQuiescence> {
        let unified_addresses = self.server.voter_list(self.round_id).await?;
        let owned_voters = self.owned_voters_on(&unified_addresses);
        self.store()
            .save_voter_list_outcome(owned_voters.as_deref())?;
        Ok(())
    }

    fn owned_voters_on(&self, unified_addresses: &[String]) -> Option<Vec<OwnedVoter>> {
        let voter_tree = VoterTree::new(self.binding.network, unified_addresses).ok()?;
        if voter_tree.root() != self.binding.round.setup().voter_list_root {
            return None;
        }
        Some(owned_voters(&self.binding.viewing_key, &voter_tree))
    }

    fn has_ended(&self, now_seconds: u64) -> bool {
        now_seconds >= self.binding.round.setup().end_time
    }

    fn prove_ballot(&self, entry_number: u32, now_seconds: u64) -> Result<(), RoundQuiescence> {
        if self.has_ended(now_seconds) {
            return Err(RoundQuiescence::RoundEnded);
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
            return Ok(());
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
        Ok(())
    }

    async fn submit_ballot(&self, ballot_id: i64, now_seconds: u64) -> Result<(), RoundQuiescence> {
        if self.has_ended(now_seconds) {
            return Err(RoundQuiescence::RoundEnded);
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
        match refusal {
            Some(Refusal::RoundEnded) => Err(RoundQuiescence::RoundEnded),
            _ => Ok(()),
        }
    }

    async fn confirm_ballot(
        &self,
        ballot_id: i64,
        now_seconds: u64,
    ) -> Result<(), RoundQuiescence> {
        let ballots = self.store().ballots()?;
        let ballot = ballots.iter().find(|ballot| ballot.ballot_id == ballot_id);
        let nullifier = ballot.ok_or(StorageError::Corrupt)?.first_nullifier;
        if self.server.is_counted(self.round_id, nullifier).await? {
            self.store()
                .save_stage(ballot_id, BallotStage::Counted, None)?;
            return Ok(());
        }
        self.submit_ballot(ballot_id, now_seconds).await
    }
}

impl<S> fmt::Debug for RoundExecutor<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "RoundExecutor({})", self.binding.account_id)
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum VotingError {
    Storage(StorageError),
    Vote(VoteError),
    RoundNotSigned,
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
            Self::RoundNotSigned => {
                formatter.write_str("no trusted key signed this round and its `ea_pk`")
            }
            Self::NoSuchAnswer => formatter.write_str("the round has no such question or option"),
            Self::NoSuchBallotAwaitingSignature => {
                formatter.write_str("no ballot with that number is waiting for a signature")
            }
        }
    }
}

impl std::error::Error for VotingError {}
