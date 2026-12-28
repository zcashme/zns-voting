use std::{
    collections::HashSet,
    fmt,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::backend::pasta_curves::group::ff::PrimeField;
use zns_voter_list::Network;
use zns_voting_circuit::{answers::Answers, name_vote::NameVoteProvingKey};

use crate::{
    round_driver::{run_round, RoundQuiescence, MAX_STEPS},
    round_executor::{RoundBinding, RoundExecutor, StepError},
    round_plan::{BallotIntent, Decision},
    storage::{StorageError, VotingDb},
    vote::VoteError,
    vote_signer::VoteSigner,
    voting_server::{Refusal, VotingServer},
};

/// Votes with Zcash names. A wallet opens one and keeps it.
pub struct VotingClient<S> {
    database: Arc<VotingDb>,
    network: Network,
    server: Arc<S>,
    proving_key: OnceLock<Arc<NameVoteProvingKey>>,
    votes_under_way: Mutex<HashSet<VoteUnderWay>>,
}

/// The round, the account and the name.
type VoteUnderWay = ([u8; 32], String, String);

impl<S: VotingServer> VotingClient<S> {
    /// Opens the file that saves how far each vote has got, or creates it.
    ///
    /// Keep the file private. Until a vote is sent it holds what links the vote to its name.
    pub fn open(path: impl AsRef<Path>, network: Network, server: S) -> Result<Self, VotingError> {
        Ok(Self {
            database: Arc::new(VotingDb::open(path)?),
            network,
            server: Arc::new(server),
            proving_key: OnceLock::new(),
            votes_under_way: Mutex::default(),
        })
    }

    /// Casts one name's votes, and returns once the server has counted them.
    ///
    /// `voter_name` is without `.zec`. `signer` is the wallet's spending key, or its hardware
    /// device.
    ///
    /// After an error, a crash or a dropped future, call this again with the same answers: it
    /// carries on where it stopped, and no vote is counted twice. It also sends any earlier
    /// answers of this name that have not been counted yet.
    ///
    /// Proving takes a while and runs on the calling thread.
    pub async fn vote(
        &self,
        voter_name: &str,
        signer: &impl VoteSigner,
        answers: &Answers,
    ) -> Result<(), VotingError> {
        let choices: Vec<_> = answers.choices().collect();
        if choices.is_empty() {
            return Err(VotingError::NoAnswers);
        }
        let round = answers.round();
        let viewing_key = signer.viewing_key();
        let account_id = hex(&viewing_key.to_bytes());
        let round_id = round.id().to_repr();
        let _under_way = self.begin((round_id, account_id.clone(), voter_name.into()))?;

        let binding = RoundBinding {
            account_id,
            voter_name: voter_name.into(),
            network: self.network,
            round: round.clone(),
            viewing_key,
        };
        let executor = RoundExecutor::new(
            Arc::clone(&self.database),
            Arc::clone(&self.server),
            binding,
            self.proving_key(),
        )?;
        save_answers(&executor, &choices)?;
        let stopped = run_and_sign_until(&executor, signer, round.setup().end_time).await?;
        result_of(stopped, &executor, &choices)
    }

    /// Built once, on the first vote.
    fn proving_key(&self) -> Arc<NameVoteProvingKey> {
        let build = || Arc::new(NameVoteProvingKey::build());
        Arc::clone(self.proving_key.get_or_init(build))
    }

    /// Two calls for one name in one round would send its votes twice, and the second refusal
    /// would hide that the first was counted.
    fn begin(&self, vote: VoteUnderWay) -> Result<UnderWay<'_>, VotingError> {
        let mut votes = self.votes_under_way.lock().expect(NO_PANIC);
        if !votes.insert(vote.clone()) {
            return Err(VotingError::AlreadyVoting);
        }
        Ok(UnderWay {
            votes: &self.votes_under_way,
            vote,
        })
    }
}

const NO_PANIC: &str = "no holder of the lock panics";

/// Ends with the call, also when the wallet drops its future.
struct UnderWay<'client> {
    votes: &'client Mutex<HashSet<VoteUnderWay>>,
    vote: VoteUnderWay,
}

impl Drop for UnderWay<'_> {
    fn drop(&mut self) {
        self.votes.lock().expect(NO_PANIC).remove(&self.vote);
    }
}

/// Saves the choices, and a skip for every question that has no decision yet. A question that
/// was answered in an earlier call keeps its answer.
fn save_answers<S: VotingServer>(
    executor: &RoundExecutor<S>,
    choices: &[(u32, u32)],
) -> Result<(), StepError> {
    let is_answered = |question: &u32| choices.iter().any(|(answered, _)| answered == question);
    let open_questions = executor.plan()?.open_questions;
    let skips = open_questions
        .into_iter()
        .filter(|question_number| !is_answered(question_number))
        .map(|question_number| (question_number, Decision::Skipped));
    let choices = choices
        .iter()
        .map(|(question_number, option_index)| (*question_number, Decision::Choice(*option_index)));
    let intents: Vec<_> = choices
        .chain(skips)
        .map(|(question_number, decision)| BallotIntent {
            question_number,
            decision,
        })
        .collect();
    executor.set_ballot_intents(&intents)?;
    Ok(())
}

/// Runs the round, signing whenever a batch waits for it. Nothing is signed from `end_time` on.
pub(crate) async fn run_and_sign_until<S: VotingServer>(
    executor: &RoundExecutor<S>,
    signer: &impl VoteSigner,
    end_time: u64,
) -> Result<RoundQuiescence, VotingError> {
    loop {
        let stopped = run_round(executor, MAX_STEPS, &now_seconds)
            .await
            .quiescence;
        // An earlier batch the server refused must not keep a new one from being signed.
        let may_need_signatures = matches!(
            stopped,
            RoundQuiescence::NeedsSignatures | RoundQuiescence::ChainTerminal
        );
        let requests = executor.signing_requests()?;
        if !may_need_signatures || requests.is_empty() {
            return Ok(stopped);
        }
        if now_seconds() >= end_time {
            return Err(VotingError::RoundEnded);
        }
        for batch in requests {
            let signatures = signer
                .sign(&batch.requests)
                .await
                .map_err(|SigningDeclined| VotingError::SigningDeclined)?;
            executor.provide_signatures(batch.batch_id, &signatures)?;
        }
    }
}

fn result_of<S: VotingServer>(
    stopped: RoundQuiescence,
    executor: &RoundExecutor<S>,
    choices: &[(u32, u32)],
) -> Result<(), VotingError> {
    match stopped {
        RoundQuiescence::NoWorkLeft => Ok(()),
        // Only a refusal of these answers is this call's failure.
        RoundQuiescence::ChainTerminal => {
            let questions: Vec<_> = choices.iter().map(|(question, _)| *question).collect();
            match executor.refusal_of(&questions)? {
                None => Ok(()),
                Some(Refusal::NullifierUsed) => Err(VotingError::AlreadyVoted),
                Some(refusal) => Err(VotingError::Refused(refusal)),
            }
        }
        RoundQuiescence::NoEligibleNames => Err(VotingError::NameNotOwned),
        RoundQuiescence::ListDoesNotMatchRound => Err(VotingError::VoterListDoesNotMatchRound),
        RoundQuiescence::RoundEnded => Err(VotingError::RoundEnded),
        RoundQuiescence::ServerUnreachable => Err(VotingError::ServerUnreachable),
        RoundQuiescence::Failed(error) => Err(error.into()),
        RoundQuiescence::NeedsSignatures
        | RoundQuiescence::NeedsBallot
        | RoundQuiescence::TooManySteps => {
            Err(VotingError::Internal(format!("stopped at {stopped:?}")))
        }
    }
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl<S> fmt::Debug for VotingClient<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VotingClient")
    }
}

/// The signer did not sign, for example because the user said no on the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigningDeclined;

/// Why a vote was not counted. Nothing is lost: every one of these leaves saved state intact.
#[derive(Debug)]
#[non_exhaustive]
pub enum VotingError {
    /// No question was answered.
    NoAnswers,
    /// The round's voter list does not have this name at one of the signer's addresses.
    NameNotOwned,
    /// This question's vote was already sent with another answer, which can no longer change.
    AnswerAlreadySent {
        question_number: u32,
    },
    /// The server has counted a vote of this name from somewhere else, such as another device.
    AlreadyVoted,
    /// Another call is voting with this name in this round right now.
    AlreadyVoting,
    RoundEnded,
    /// The server's voter list is not the one the round was made for. Nothing was sent.
    VoterListDoesNotMatchRound,
    /// The server did not answer. The votes may or may not have been counted; vote again to
    /// find out.
    ServerUnreachable,
    Refused(Refusal),
    SigningDeclined,
    /// The signer returned signatures that do not fit the votes.
    WrongSignatures,
    Database(String),
    Internal(String),
}

impl From<StorageError> for VotingError {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::IntentConflictsWithSentVote { question_number } => {
                Self::AnswerAlreadySent { question_number }
            }
            other => Self::Database(other.to_string()),
        }
    }
}

impl From<StepError> for VotingError {
    fn from(error: StepError) -> Self {
        match error {
            StepError::Storage(error) => error.into(),
            StepError::Vote(VoteError::InvalidSignature | VoteError::WrongNumberOfSignatures) => {
                Self::WrongSignatures
            }
            other => Self::Internal(other.to_string()),
        }
    }
}

impl fmt::Display for VotingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NoAnswers => "no question was answered",
            Self::NameNotOwned => "the name is not on the voter list with this wallet's address",
            Self::AnswerAlreadySent { question_number } => {
                return write!(
                    formatter,
                    "question {question_number} already has a vote on its way that says otherwise"
                )
            }
            Self::AlreadyVoted => "this name has already voted",
            Self::AlreadyVoting => "a vote with this name is already under way",
            Self::RoundEnded => "the round has ended",
            Self::VoterListDoesNotMatchRound => "the server's voter list is not the round's",
            Self::ServerUnreachable => "the voting server did not answer",
            Self::Refused(refusal) => {
                return write!(formatter, "the server refused the vote: {refusal:?}")
            }
            Self::SigningDeclined => "the vote was not signed",
            Self::WrongSignatures => "the signatures do not fit the votes",
            Self::Database(error) => error,
            Self::Internal(error) => return write!(formatter, "voting failed: {error}"),
        })
    }
}

impl std::error::Error for VotingError {}
