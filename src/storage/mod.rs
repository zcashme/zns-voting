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
/// It holds each vote's mask until the vote is sent. Whoever reads a mask can tell which name
/// cast that vote.
pub struct VotingDb {
    connection: Mutex<Connection>,
}

impl VotingDb {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::prepare(Connection::open(path)?)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, StorageError> {
        Self::prepare(Connection::open_in_memory()?)
    }

    fn prepare(connection: Connection) -> Result<Self, StorageError> {
        connection.execute_batch("PRAGMA foreign_keys = ON;")?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        let table_count: i64 =
            connection.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
        if version != schema::VERSION && (version != 0 || table_count != 0) {
            return Err(StorageError::AnotherVersion);
        }
        connection.execute_batch(&format!(
            "BEGIN; {} PRAGMA user_version = {}; COMMIT;",
            schema::SCHEMA,
            schema::VERSION
        ))?;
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

/// How far a batch of votes has got. Each stage is saved before the next begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum BatchStage {
    Proven = 1,
    Signed = 2,
    /// Handed to the server. Until an answer is saved, it may or may not have been counted.
    Sending = 3,
    Counted = 4,
    Refused = 5,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BatchVote {
    pub(crate) name: String,
    pub(crate) question_number: u32,
    pub(crate) option_index: u32,
    pub(crate) nullifier: pallas::Base,
}

#[derive(Clone, Debug)]
pub(crate) struct StoredBatch {
    pub(crate) batch_id: i64,
    pub(crate) stage: BatchStage,
    pub(crate) refusal: Option<Refusal>,
    pub(crate) votes: Vec<BatchVote>,
}

/// One account's saved state for one round. The voter list is the account's; decisions and
/// batches are one name's.
pub(crate) struct RoundStore<'db> {
    pub(crate) db: &'db VotingDb,
    pub(crate) round_id: pallas::Base,
    pub(crate) account_id: &'db str,
    pub(crate) voter_name: &'db str,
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

    /// Saves the outcome of loading the voter list: the wallet's names, or that the list was
    /// not the round's.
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
                "INSERT OR REPLACE INTO owned_voter (round_id, account_id, name, address, position, siblings)
                 VALUES (:round_id, :account_id, :name, :address, :position, :siblings)",
                named_params! {
                    ":round_id": round_id,
                    ":account_id": account_id,
                    ":name": voter.name,
                    ":address": voter.address.to_raw_address_bytes(),
                    ":position": voter.path.position(),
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
            "SELECT name, address, position, siblings FROM owned_voter
             WHERE round_id = :round_id AND account_id = :account_id ORDER BY name",
        )?;
        let rows = statement.query_map(
            named_params! { ":round_id": round_id, ":account_id": account_id },
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        let mut owned_voters = Vec::new();
        for row in rows {
            let (name, address, position, siblings): (String, Vec<u8>, u32, Vec<u8>) = row?;
            owned_voters.push(read_owned_voter(name, &address, position, &siblings)?);
        }
        Ok(owned_voters)
    }

    pub(crate) fn intents(&self) -> Result<BTreeMap<u32, Decision>, StorageError> {
        let (round_id, account_id) = self.scope();
        let connection = self.db.connection();
        let mut statement = connection.prepare(
            "SELECT question_number, choice FROM ballot_intent
             WHERE round_id = :round_id AND account_id = :account_id AND voter_name = :voter_name",
        )?;
        let rows = statement.query_map(
            named_params! { ":round_id": round_id, ":account_id": account_id, ":voter_name": self.voter_name },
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

    /// Saves all the decisions or none. A decision that disagrees with a vote already handed to
    /// the server is refused. Votes not yet handed over that it changes are dropped, to be
    /// proven again.
    pub(crate) fn save_intents(&self, intents: &[(u32, Decision)]) -> Result<(), StorageError> {
        let (round_id, account_id) = self.scope();
        let mut connection = self.db.connection();
        let transaction = connection.transaction()?;
        for (question_number, decision) in intents {
            let choice = match decision {
                Decision::Choice(option_index) => Some(*option_index),
                Decision::Skipped => None,
            };
            let disagreeing_batches = |handed_over: bool| -> Result<Vec<i64>, rusqlite::Error> {
                let comparison = if handed_over { ">=" } else { "<" };
                let mut statement = transaction.prepare(&format!(
                    "SELECT DISTINCT vote_batch.batch_id FROM vote_batch JOIN batch_vote USING (batch_id)
                     WHERE round_id = :round_id AND account_id = :account_id
                       AND voter_name = :voter_name
                       AND question_number = :question_number
                       AND stage {comparison} :sending
                       AND stage != :refused
                       AND (:choice IS NULL OR option_index != :choice)"
                ))?;
                let rows = statement.query_map(
                    named_params! {
                        ":round_id": round_id,
                        ":account_id": account_id, ":voter_name": self.voter_name,
                        ":question_number": question_number,
                        ":sending": BatchStage::Sending as i64,
                        ":refused": BatchStage::Refused as i64,
                        ":choice": choice,
                    },
                    |row| row.get(0),
                )?;
                rows.collect()
            };
            if !disagreeing_batches(true)?.is_empty() {
                return Err(StorageError::IntentConflictsWithSentVote {
                    question_number: *question_number,
                });
            }
            for batch_id in disagreeing_batches(false)? {
                transaction.execute(
                    "DELETE FROM vote_batch WHERE batch_id = :batch_id",
                    named_params! { ":batch_id": batch_id },
                )?;
            }
            transaction.execute(
                "INSERT OR REPLACE INTO ballot_intent (round_id, account_id, voter_name, question_number, choice)
                 VALUES (:round_id, :account_id, :voter_name, :question_number, :choice)",
                named_params! {
                    ":round_id": round_id,
                    ":account_id": account_id, ":voter_name": self.voter_name,
                    ":question_number": question_number,
                    ":choice": choice,
                },
            )?;
        }
        Ok(transaction.commit()?)
    }

    pub(crate) fn batches(&self) -> Result<Vec<StoredBatch>, StorageError> {
        let (round_id, account_id) = self.scope();
        let connection = self.db.connection();
        let mut statement = connection.prepare(
            "SELECT batch_id, stage, refusal FROM vote_batch
             WHERE round_id = :round_id AND account_id = :account_id AND voter_name = :voter_name ORDER BY batch_id",
        )?;
        let rows = statement.query_map(
            named_params! { ":round_id": round_id, ":account_id": account_id, ":voter_name": self.voter_name },
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let mut batches = Vec::new();
        for row in rows {
            let (batch_id, stage, refusal): (i64, i64, Option<i64>) = row?;
            let mut statement = connection.prepare(
                "SELECT name, question_number, option_index, nullifier FROM batch_vote
                 WHERE batch_id = :batch_id ORDER BY place",
            )?;
            let votes = statement.query_map(named_params! { ":batch_id": batch_id }, |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            })?;
            let mut batch_votes = Vec::new();
            for vote in votes {
                let (name, question_number, option_index, nullifier) = vote?;
                batch_votes.push(BatchVote {
                    name,
                    question_number,
                    option_index,
                    nullifier: read_field_element(&nullifier)?,
                });
            }
            batches.push(StoredBatch {
                batch_id,
                stage: read_stage(stage)?,
                refusal: refusal.map(read_refusal),
                votes: batch_votes,
            });
        }
        Ok(batches)
    }

    pub(crate) fn save_proven_batch(
        &self,
        proven_votes: &[u8],
        votes: &[BatchVote],
    ) -> Result<i64, StorageError> {
        let (round_id, account_id) = self.scope();
        let mut connection = self.db.connection();
        let transaction = connection.transaction()?;
        transaction.execute(
            "INSERT INTO vote_batch (round_id, account_id, voter_name, stage, proven_votes)
             VALUES (:round_id, :account_id, :voter_name, :stage, :proven_votes)",
            named_params! {
                ":round_id": round_id,
                ":account_id": account_id, ":voter_name": self.voter_name,
                ":stage": BatchStage::Proven as i64,
                ":proven_votes": proven_votes,
            },
        )?;
        let batch_id = transaction.last_insert_rowid();
        for (place, vote) in votes.iter().enumerate() {
            transaction.execute(
                "INSERT INTO batch_vote (batch_id, place, name, question_number, option_index, nullifier)
                 VALUES (:batch_id, :place, :name, :question_number, :option_index, :nullifier)",
                named_params! {
                    ":batch_id": batch_id,
                    ":place": place as i64,
                    ":name": vote.name,
                    ":question_number": vote.question_number,
                    ":option_index": vote.option_index,
                    ":nullifier": vote.nullifier.to_repr(),
                },
            )?;
        }
        transaction.commit()?;
        Ok(batch_id)
    }

    pub(crate) fn proven_votes(&self, batch_id: i64) -> Result<Option<Vec<u8>>, StorageError> {
        self.batch_column(batch_id, "proven_votes")
    }

    pub(crate) fn signed_batch(&self, batch_id: i64) -> Result<Option<Vec<u8>>, StorageError> {
        self.batch_column(batch_id, "signed_batch")
    }

    fn batch_column(&self, batch_id: i64, column: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let (round_id, account_id) = self.scope();
        let bytes: Option<Option<Vec<u8>>> = self
            .db
            .connection()
            .query_row(
                &format!(
                    "SELECT {column} FROM vote_batch
                     WHERE batch_id = :batch_id AND round_id = :round_id AND account_id = :account_id"
                ),
                named_params! { ":batch_id": batch_id, ":round_id": round_id, ":account_id": account_id },
                |row| row.get(0),
            )
            .optional()?;
        Ok(bytes.flatten())
    }

    /// Moves a proven batch to signed. Does nothing to a batch that is anywhere else.
    pub(crate) fn save_signed_batch(
        &self,
        batch_id: i64,
        signed_batch: &[u8],
    ) -> Result<(), StorageError> {
        let (round_id, account_id) = self.scope();
        self.db.connection().execute(
            "UPDATE vote_batch SET stage = :signed, signed_batch = :signed_batch
             WHERE batch_id = :batch_id AND round_id = :round_id AND account_id = :account_id
               AND stage = :proven",
            named_params! {
                ":signed": BatchStage::Signed as i64,
                ":signed_batch": signed_batch,
                ":batch_id": batch_id,
                ":round_id": round_id,
                ":account_id": account_id,
                ":proven": BatchStage::Proven as i64,
            },
        )?;
        Ok(())
    }

    pub(crate) fn save_stage(
        &self,
        batch_id: i64,
        stage: BatchStage,
        refusal: Option<Refusal>,
    ) -> Result<(), StorageError> {
        let (round_id, account_id) = self.scope();
        self.db.connection().execute(
            "UPDATE vote_batch SET stage = :stage, refusal = :refusal
             WHERE batch_id = :batch_id AND round_id = :round_id AND account_id = :account_id",
            named_params! {
                ":stage": stage as i64,
                ":refusal": refusal.map(write_refusal),
                ":batch_id": batch_id,
                ":round_id": round_id,
                ":account_id": account_id,
            },
        )?;
        Ok(())
    }
}

fn read_owned_voter(
    name: String,
    address: &[u8],
    position: u32,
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
    Ok(OwnedVoter {
        name,
        address,
        path,
    })
}

fn read_field_element(bytes: &[u8]) -> Result<pallas::Base, StorageError> {
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| StorageError::Corrupt)?;
    Option::from(pallas::Base::from_repr(bytes)).ok_or(StorageError::Corrupt)
}

fn read_stage(stage: i64) -> Result<BatchStage, StorageError> {
    Ok(match stage {
        1 => BatchStage::Proven,
        2 => BatchStage::Signed,
        3 => BatchStage::Sending,
        4 => BatchStage::Counted,
        5 => BatchStage::Refused,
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
    /// The file was made by another version of this crate, or by another program.
    AnotherVersion,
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
            Self::AnotherVersion => {
                formatter.write_str("the file is not a voting database this version can read")
            }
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
