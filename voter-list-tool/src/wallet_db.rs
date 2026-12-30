//! Reads the registry's notes from a `zcash_client_sqlite` wallet database.

use std::path::Path;

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use zcash_address::unified::{Container, Encoding, Fvk, Ufvk};
use zns_voter_list::backend::{
    orchard::{
        keys::{Diversifier, FullViewingKey},
        note::{ExtractedNoteCommitment, Note, NoteVersion, RandomSeed, Rho},
        value::NoteValue,
    },
    zip32::Scope,
};

use crate::{Error, Registry};

/// What one transaction did with the registry's notes.
#[derive(Debug)]
pub(crate) struct RegistryTransaction {
    pub(crate) height: u32,
    pub(crate) received: Vec<ReceivedNote>,
    /// Nullifiers of the registry notes it spent.
    pub(crate) spent: Vec<[u8; 32]>,
}

#[derive(Debug)]
pub(crate) struct ReceivedNote {
    pub(crate) value: u64,
    pub(crate) memo: Vec<u8>,
    pub(crate) rseed: [u8; 32],
    pub(crate) nullifier: [u8; 32],
    pub(crate) commitment: [u8; 32],
}

pub(crate) struct WalletDb {
    connection: Connection,
}

impl WalletDb {
    pub(crate) fn open(path: &Path) -> Result<Self, Error> {
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(Self { connection })
    }

    /// The block's hash as the chain orders its bytes, the reverse of how it is shown.
    pub(crate) fn block_hash(&self, height: u32) -> Result<[u8; 32], Error> {
        self.connection
            .query_row(
                "SELECT hash FROM blocks WHERE height = ?1",
                [height],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(Error::BlockNotScanned(height))
    }

    /// The transactions that received or spent a registry note, up to and including this block,
    /// in the chain's order.
    pub(crate) fn registry_transactions(
        &self,
        registry: &Registry<'_>,
        last_height: u32,
    ) -> Result<Vec<RegistryTransaction>, Error> {
        let (account, viewing_key) = self.registry_account(registry)?;
        let mut transactions = self.connection.prepare(
            "SELECT id_tx, mined_height FROM transactions
             WHERE mined_height <= ?2 AND (
                 id_tx IN (SELECT transaction_id FROM ironwood_received_notes WHERE account_id = ?1)
                 OR id_tx IN (
                     SELECT spend.transaction_id FROM ironwood_received_note_spends spend
                     JOIN ironwood_received_notes note ON note.id = spend.ironwood_received_note_id
                     WHERE note.account_id = ?1
                 )
             )
             ORDER BY mined_height, tx_index",
        )?;
        let transactions = transactions
            .query_map((account, last_height), |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<Vec<(i64, u32)>, _>>()?;
        transactions
            .into_iter()
            .map(|(id, height)| {
                Ok(RegistryTransaction {
                    height,
                    received: self.received_notes(account, &viewing_key, id)?,
                    spent: self.spent_notes(account, id)?,
                })
            })
            .collect()
    }

    fn registry_account(&self, registry: &Registry<'_>) -> Result<(i64, FullViewingKey), Error> {
        let registry_key = orchard_part(registry.viewing_key).ok_or(Error::RegistryNotWatched)?;
        let mut accounts = self
            .connection
            .prepare("SELECT id, ufvk FROM accounts WHERE ufvk IS NOT NULL")?;
        let accounts = accounts
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<Vec<(i64, String)>, _>>()?;
        let (account, _) = accounts
            .into_iter()
            .find(|(_, viewing_key)| orchard_part(viewing_key) == Some(registry_key))
            .ok_or(Error::RegistryNotWatched)?;
        let viewing_key =
            FullViewingKey::from_bytes(&registry_key).ok_or(Error::RegistryNotWatched)?;
        Ok((account, viewing_key))
    }

    fn received_notes(
        &self,
        account: i64,
        viewing_key: &FullViewingKey,
        transaction: i64,
    ) -> Result<Vec<ReceivedNote>, Error> {
        let mut notes = self.connection.prepare_cached(
            "SELECT value, memo, rseed, nf, rho, diversifier, recipient_key_scope
             FROM ironwood_received_notes
             WHERE account_id = ?1 AND transaction_id = ?2
             ORDER BY action_index",
        )?;
        let mut rows = notes.query((account, transaction))?;
        let mut received = Vec::new();
        while let Some(row) = rows.next()? {
            let value = row.get(0)?;
            let rseed = row.get(2)?;
            let scope = match row.get(6)? {
                1i64 => Scope::Internal,
                _ => Scope::External,
            };
            let recipient = viewing_key.address(Diversifier::from_bytes(row.get(5)?), scope);
            let commitment = Option::from(Rho::from_bytes(&row.get(4)?))
                .and_then(|rho| {
                    let rseed = Option::from(RandomSeed::from_bytes(rseed, &rho))?;
                    let value = NoteValue::from_raw(value);
                    Option::from(Note::from_parts(
                        recipient,
                        value,
                        rho,
                        rseed,
                        NoteVersion::V3,
                    ))
                })
                .map(|note: Note| ExtractedNoteCommitment::from(note.commitment()).to_bytes())
                .ok_or(Error::InvalidNote)?;
            received.push(ReceivedNote {
                value,
                memo: row.get(1)?,
                rseed,
                nullifier: row.get(3)?,
                commitment,
            });
        }
        Ok(received)
    }

    fn spent_notes(&self, account: i64, transaction: i64) -> Result<Vec<[u8; 32]>, Error> {
        let mut spends = self.connection.prepare_cached(
            "SELECT note.nf FROM ironwood_received_note_spends spend
             JOIN ironwood_received_notes note ON note.id = spend.ironwood_received_note_id
             WHERE note.account_id = ?1 AND spend.transaction_id = ?2",
        )?;
        let spends = spends.query_map((account, transaction), |row| row.get(0))?;
        Ok(spends.collect::<Result<_, _>>()?)
    }
}

/// The part of a unified full viewing key that reads Ironwood notes.
fn orchard_part(viewing_key: &str) -> Option<[u8; 96]> {
    let (_, _, viewing_key) = Ufvk::decode(viewing_key).ok()?;
    viewing_key.items().into_iter().find_map(|item| match item {
        Fvk::Orchard(bytes) => Some(bytes),
        _ => None,
    })
}
