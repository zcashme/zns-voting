mod schema;

use std::{
    collections::BTreeMap,
    fmt,
    path::Path,
    sync::{Mutex, MutexGuard},
};

use crate::backend::orchard::Address;
use crate::backend::pasta_curves::{group::ff::PrimeField, pallas};
use rusqlite::{named_params, Connection, OptionalExtension};
use zns_voting_circuit::name_vote::{VoterTreePath, VOTER_TREE_DEPTH};

use crate::{eligibility::OwnedVoter, round_plan::Decision, voting_server::Refusal};

/// Everything the SDK remembers, in one SQLite file beside the wallet's own.
///
/// It holds each vote's mask until the vote is sent. Whoever reads a mask can tell which entry
/// cast that vote.
pub struct VotingDb {
    connection: Mutex<Connection>,
}

impl VotingDb {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::prepare(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        Self::prepare(Connection::open_in_memory()?)
    }

    fn prepare(connection: Connection) -> Result<Self, StorageError> {
        connection.execute_batch(schema::SCHEMA)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    fn connection(&self) -> MutexGuard<'_, Connection> {
        self.connection
            .lock()
            .expect("no holder of the lock panics")
    }
}

impl fmt::Debug for VotingDb {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VotingDb")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VoterListStatus {
    NotLoaded,
    Loaded,
    DoesNotMatchRound,
}

/// How far a ballot has got. Each stage is saved before the next begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum BallotStage {
    Proven = 1,
    Signed = 2,
    /// Handed to the server. Until an answer is saved, it may or may not have been counted.
    Sending = 3,
    Counted = 4,
    Refused = 5,
}

#[derive(Clone, Debug)]
pub(crate) struct StoredBallot {
    pub(crate) ballot_id: i64,
    /// The entry whose votes the ballot holds.
    pub(crate) entry_number: u32,
    /// The nullifier of its first vote. A server counts all of a ballot's votes or none, so one
    /// nullifier tells whether the ballot was counted.
    pub(crate) first_nullifier: pallas::Base,
    pub(crate) stage: BallotStage,
    pub(crate) refusal: Option<Refusal>,
}

/// One account's saved state for one round.
pub(crate) struct RoundStore<'db> {
    pub(crate) db: &'db VotingDb,
    pub(crate) round_id: pallas::Base,
    pub(crate) account_id: &'db str,
}

impl RoundStore<'_> {
    fn scope(&self) -> ([u8; 32], &str) {
        (self.round_id.to_repr(), self.account_id)
    }

    /// Remembers which viewing key this account uses in this round, and refuses another.
    pub(crate) fn bind_viewing_key(&self, viewing_key: &[u8]) -> Result<(), StorageError> {
        let (round_id, account_id) = self.scope();
        let connection = self.db.connection();
        connection.execute(
            "INSERT OR IGNORE INTO round_account (round_id, account_id, viewing_key)
             VALUES (:round_id, :account_id, :viewing_key)",
            named_params! { ":round_id": round_id, ":account_id": account_id, ":viewing_key": viewing_key },
        )?;
        let stored: Vec<u8> = connection.query_row(
            "SELECT viewing_key FROM round_account
             WHERE round_id = :round_id AND account_id = :account_id",
            named_params! { ":round_id": round_id, ":account_id": account_id },
            |row| row.get(0),
        )?;
        if stored == viewing_key {
            Ok(())
        } else {
            Err(StorageError::AnotherViewingKey)
        }
    }

    pub(crate) fn voter_list_status(&self) -> Result<VoterListStatus, StorageError> {
        let (round_id, account_id) = self.scope();
        let status: i64 = self.db.connection().query_row(
            "SELECT voter_list_status FROM round_account
             WHERE round_id = :round_id AND account_id = :account_id",
            named_params! { ":round_id": round_id, ":account_id": account_id },
            |row| row.get(0),
        )?;
        Ok(match status {
            0 => VoterListStatus::NotLoaded,
            1 => VoterListStatus::Loaded,
            _ => VoterListStatus::DoesNotMatchRound,
        })
    }

    /// Saves the outcome of loading the voter list: the wallet's entries, or that the list
    /// was not the round's.
    pub(crate) fn save_voter_list_outcome(
        &self,
        owned_voters: Option<&[OwnedVoter]>,
    ) -> Result<(), StorageError> {
        let (round_id, account_id) = self.scope();
        let mut connection = self.db.connection();
        let transaction = connection.transaction()?;
        for voter in owned_voters.unwrap_or_default() {
            let siblings: Vec<u8> = voter
                .path
                .siblings()
                .iter()
                .flat_map(|sibling| sibling.to_repr())
                .collect();
            transaction.execute(
                "INSERT OR REPLACE INTO owned_voter (round_id, account_id, position, address, siblings)
                 VALUES (:round_id, :account_id, :position, :address, :siblings)",
                named_params! {
                    ":round_id": round_id,
                    ":account_id": account_id,
                    ":position": voter.entry_number(),
                    ":address": voter.address.to_raw_address_bytes(),
                    ":siblings": siblings,
                },
            )?;
        }
        let status = if owned_voters.is_some() { 1 } else { 2 };
        transaction.execute(
            "UPDATE round_account SET voter_list_status = :status
             WHERE round_id = :round_id AND account_id = :account_id",
            named_params! { ":status": status, ":round_id": round_id, ":account_id": account_id },
        )?;
        Ok(transaction.commit()?)
    }

    pub(crate) fn owned_voters(&self) -> Result<Vec<OwnedVoter>, StorageError> {
        let (round_id, account_id) = self.scope();
        let connection = self.db.connection();
        let mut statement = connection.prepare(
            "SELECT position, address, siblings FROM owned_voter
             WHERE round_id = :round_id AND account_id = :account_id ORDER BY position",
        )?;
        let rows = statement.query_map(
            named_params! { ":round_id": round_id, ":account_id": account_id },
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let mut owned_voters = Vec::new();
        for row in rows {
            let (position, address, siblings): (u32, Vec<u8>, Vec<u8>) = row?;
            owned_voters.push(read_owned_voter(position, &address, &siblings)?);
        }
        Ok(owned_voters)
    }

    pub(crate) fn intents(&self) -> Result<BTreeMap<u32, Decision>, StorageError> {
        let (round_id, account_id) = self.scope();
        let connection = self.db.connection();
        let mut statement = connection.prepare(
            "SELECT question_number, choice FROM ballot_intent
             WHERE round_id = :round_id AND account_id = :account_id",
        )?;
        let rows = statement.query_map(
            named_params! { ":round_id": round_id, ":account_id": account_id },
            |row| Ok((row.get::<_, u32>(0)?, row.get::<_, Option<u32>>(1)?)),
        )?;
        let mut intents = BTreeMap::new();
        for row in rows {
            let (question_number, choice) = row?;
            intents.insert(
                question_number,
                choice.map_or(Decision::Skipped, Decision::Choice),
            );
        }
        Ok(intents)
    }

    /// Saves all the decisions or none.
    ///
    /// A ballot holds an answer to every question. So once one of the account's ballots has been
    /// handed to the server, a decision that changes any answer is refused: the account's other
    /// entries would vote differently. Before that, a changed answer drops every ballot not yet
    /// handed over, to be proven again: a ballot is one signed envelope.
    pub(crate) fn save_intents(&self, intents: &[(u32, Decision)]) -> Result<(), StorageError> {
        let (round_id, account_id) = self.scope();
        let mut connection = self.db.connection();
        let transaction = connection.transaction()?;
        let choice_of = |decision: &Decision| match decision {
            Decision::Choice(option_index) => Some(*option_index),
            Decision::Skipped => None,
        };
        let mut first_changed_question = None;
        for (question_number, decision) in intents {
            let saved: Option<Option<u32>> = transaction
                .query_row(
                    "SELECT choice FROM ballot_intent
                     WHERE round_id = :round_id AND account_id = :account_id
                       AND question_number = :question_number",
                    named_params! {
                        ":round_id": round_id,
                        ":account_id": account_id,
                        ":question_number": question_number,
                    },
                    |row| row.get(0),
                )
                .optional()?;
            if saved != Some(choice_of(decision)) {
                first_changed_question.get_or_insert(*question_number);
            }
        }
        if let Some(question_number) = first_changed_question {
            let handed_over: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM ballot
                 WHERE round_id = :round_id AND account_id = :account_id
                   AND stage >= :sending AND stage != :refused",
                named_params! {
                    ":round_id": round_id,
                    ":account_id": account_id,
                    ":sending": BallotStage::Sending as i64,
                    ":refused": BallotStage::Refused as i64,
                },
                |row| row.get(0),
            )?;
            if handed_over > 0 {
                return Err(StorageError::IntentConflictsWithSentVote { question_number });
            }
            transaction.execute(
                "DELETE FROM ballot
                 WHERE round_id = :round_id AND account_id = :account_id AND stage < :sending",
                named_params! {
                    ":round_id": round_id,
                    ":account_id": account_id,
                    ":sending": BallotStage::Sending as i64,
                },
            )?;
        }
        for (question_number, decision) in intents {
            transaction.execute(
                "INSERT OR REPLACE INTO ballot_intent (round_id, account_id, question_number, choice)
                 VALUES (:round_id, :account_id, :question_number, :choice)",
                named_params! {
                    ":round_id": round_id,
                    ":account_id": account_id,
                    ":question_number": question_number,
                    ":choice": choice_of(decision),
                },
            )?;
        }
        Ok(transaction.commit()?)
    }

    pub(crate) fn ballots(&self) -> Result<Vec<StoredBallot>, StorageError> {
        let (round_id, account_id) = self.scope();
        let connection = self.db.connection();
        let mut statement = connection.prepare(
            "SELECT ballot_id, entry_number, first_nullifier, stage, refusal
             FROM ballot
             WHERE round_id = :round_id AND account_id = :account_id ORDER BY ballot_id",
        )?;
        let rows = statement.query_map(
            named_params! { ":round_id": round_id, ":account_id": account_id },
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )?;
        let mut ballots = Vec::new();
        for row in rows {
            let (ballot_id, entry_number, nullifier, stage, refusal): (
                _,
                _,
                Vec<u8>,
                _,
                Option<i64>,
            ) = row?;
            ballots.push(StoredBallot {
                ballot_id,
                entry_number,
                first_nullifier: read_field_element(&nullifier)?,
                stage: read_stage(stage)?,
                refusal: refusal.map(read_refusal),
            });
        }
        Ok(ballots)
    }

    pub(crate) fn save_proven_ballot(
        &self,
        proven_ballot: &[u8],
        entry_number: u32,
        first_nullifier: pallas::Base,
    ) -> Result<(), StorageError> {
        let (round_id, account_id) = self.scope();
        self.db.connection().execute(
            "INSERT INTO ballot (round_id, account_id, entry_number, first_nullifier, stage,
                                 proven_ballot)
             VALUES (:round_id, :account_id, :entry_number, :first_nullifier, :stage,
                     :proven_ballot)",
            named_params! {
                ":round_id": round_id,
                ":account_id": account_id,
                ":entry_number": entry_number,
                ":first_nullifier": first_nullifier.to_repr(),
                ":stage": BallotStage::Proven as i64,
                ":proven_ballot": proven_ballot,
            },
        )?;
        Ok(())
    }

    pub(crate) fn proven_ballot(&self, ballot_id: i64) -> Result<Option<Vec<u8>>, StorageError> {
        self.ballot_column(ballot_id, "proven_ballot")
    }

    pub(crate) fn signed_ballot(&self, ballot_id: i64) -> Result<Option<Vec<u8>>, StorageError> {
        self.ballot_column(ballot_id, "signed_ballot")
    }

    fn ballot_column(&self, ballot_id: i64, column: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let (round_id, account_id) = self.scope();
        let bytes: Option<Option<Vec<u8>>> = self
            .db
            .connection()
            .query_row(
                &format!(
                    "SELECT {column} FROM ballot
                     WHERE ballot_id = :ballot_id AND round_id = :round_id AND account_id = :account_id"
                ),
                named_params! { ":ballot_id": ballot_id, ":round_id": round_id, ":account_id": account_id },
                |row| row.get(0),
            )
            .optional()?;
        Ok(bytes.flatten())
    }

    /// Moves proven ballots to signed, all or none. Does nothing to a ballot that is anywhere
    /// else.
    pub(crate) fn save_signed_ballots(
        &self,
        signed_ballots: &[(i64, Vec<u8>)],
    ) -> Result<(), StorageError> {
        let (round_id, account_id) = self.scope();
        let mut connection = self.db.connection();
        let transaction = connection.transaction()?;
        for (ballot_id, signed_ballot) in signed_ballots {
            transaction.execute(
                "UPDATE ballot SET stage = :signed, signed_ballot = :signed_ballot
                 WHERE ballot_id = :ballot_id AND round_id = :round_id AND account_id = :account_id
                   AND stage = :proven",
                named_params! {
                    ":signed": BallotStage::Signed as i64,
                    ":signed_ballot": signed_ballot,
                    ":ballot_id": ballot_id,
                    ":round_id": round_id,
                    ":account_id": account_id,
                    ":proven": BallotStage::Proven as i64,
                },
            )?;
        }
        Ok(transaction.commit()?)
    }

    pub(crate) fn save_stage(
        &self,
        ballot_id: i64,
        stage: BallotStage,
        refusal: Option<Refusal>,
    ) -> Result<(), StorageError> {
        let (round_id, account_id) = self.scope();
        self.db.connection().execute(
            "UPDATE ballot SET stage = :stage, refusal = :refusal
             WHERE ballot_id = :ballot_id AND round_id = :round_id AND account_id = :account_id",
            named_params! {
                ":stage": stage as i64,
                ":refusal": refusal.map(write_refusal),
                ":ballot_id": ballot_id,
                ":round_id": round_id,
                ":account_id": account_id,
            },
        )?;
        Ok(())
    }
}

fn read_owned_voter(
    position: u32,
    address: &[u8],
    siblings: &[u8],
) -> Result<OwnedVoter, StorageError> {
    let address: &[u8; 43] = address.try_into().map_err(|_| StorageError::Corrupt)?;
    let address =
        Option::from(Address::from_raw_address_bytes(address)).ok_or(StorageError::Corrupt)?;
    let (siblings, rest) = siblings.as_chunks::<32>();
    if siblings.len() != VOTER_TREE_DEPTH || !rest.is_empty() {
        return Err(StorageError::Corrupt);
    }
    let mut path_siblings = [pallas::Base::zero(); VOTER_TREE_DEPTH];
    for (sibling, bytes) in path_siblings.iter_mut().zip(siblings) {
        *sibling = read_field_element(bytes)?;
    }
    let path = VoterTreePath::new(position, path_siblings).map_err(|_| StorageError::Corrupt)?;
    Ok(OwnedVoter { address, path })
}

fn read_field_element(bytes: &[u8]) -> Result<pallas::Base, StorageError> {
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| StorageError::Corrupt)?;
    Option::from(pallas::Base::from_repr(bytes)).ok_or(StorageError::Corrupt)
}

fn read_stage(stage: i64) -> Result<BallotStage, StorageError> {
    Ok(match stage {
        1 => BallotStage::Proven,
        2 => BallotStage::Signed,
        3 => BallotStage::Sending,
        4 => BallotStage::Counted,
        5 => BallotStage::Refused,
        _ => return Err(StorageError::Corrupt),
    })
}

fn write_refusal(refusal: Refusal) -> i64 {
    match refusal {
        Refusal::UnknownRound => 1,
        Refusal::RoundEnded => 2,
        Refusal::NullifierUsed => 3,
        _ => 4,
    }
}

fn read_refusal(refusal: i64) -> Refusal {
    match refusal {
        1 => Refusal::UnknownRound,
        2 => Refusal::RoundEnded,
        3 => Refusal::NullifierUsed,
        _ => Refusal::Invalid,
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum StorageError {
    Sqlite(rusqlite::Error),
    Corrupt,
    /// This account already takes part in this round with another viewing key.
    AnotherViewingKey,
    /// The decision disagrees with a vote that was already handed to the server.
    IntentConflictsWithSentVote {
        question_number: u32,
    },
}

impl From<rusqlite::Error> for StorageError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(error) => write!(formatter, "the voting database failed: {error}"),
            Self::Corrupt => formatter.write_str("the voting database holds something unreadable"),
            Self::AnotherViewingKey => {
                formatter.write_str("the account takes part in this round with another viewing key")
            }
            Self::IntentConflictsWithSentVote { question_number } => write!(
                formatter,
                "question {question_number} already has a vote on its way that says otherwise"
            ),
        }
    }
}

impl std::error::Error for StorageError {}
