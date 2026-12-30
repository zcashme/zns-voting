use rusqlite::Connection;
use tempfile::NamedTempFile;
use voter_list_tool::{Error, LeftOut, Registry, VoterList};
use zcash_address::unified::{self, Encoding, Fvk, Receiver, Revision, Ufvk, Uitem};
use zns_verify::{name_note_rseed, Memo, NameNote, PrevCmx};
use zns_voter_list::{
    backend::orchard::{
        keys::{FullViewingKey, Scope, SpendingKey},
        note::{ExtractedNoteCommitment, Note, NoteVersion, RandomSeed, Rho},
        value::NoteValue,
    },
    Network,
};

pub const BIRTHDAY: u32 = 100;

/// The columns the tool reads, as `zcash_client_sqlite` declares them.
const TABLES: &str = "
    CREATE TABLE accounts (id INTEGER PRIMARY KEY, ufvk TEXT);
    CREATE TABLE blocks (height INTEGER PRIMARY KEY, hash BLOB NOT NULL);
    CREATE TABLE transactions (
        id_tx INTEGER PRIMARY KEY, mined_height INTEGER, tx_index INTEGER
    );
    CREATE TABLE ironwood_received_notes (
        id INTEGER PRIMARY KEY, transaction_id INTEGER NOT NULL, action_index INTEGER NOT NULL,
        account_id INTEGER NOT NULL, diversifier BLOB NOT NULL, value INTEGER NOT NULL,
        rho BLOB NOT NULL, rseed BLOB NOT NULL, nf BLOB UNIQUE, memo BLOB,
        recipient_key_scope INTEGER
    );
    CREATE TABLE ironwood_received_note_spends (
        ironwood_received_note_id INTEGER NOT NULL, transaction_id INTEGER NOT NULL
    );";

pub fn viewing_key(owner: u8) -> FullViewingKey {
    (&SpendingKey::from_bytes([owner; 32]).unwrap()).into()
}

pub fn unified_viewing_key(network: Network, owner: u8) -> String {
    let orchard_part = Uitem::Data(Fvk::Orchard(viewing_key(owner).to_bytes()));
    Ufvk::try_from_items(Revision::R0, vec![orchard_part])
        .unwrap()
        .encode(&network)
}

pub fn unified_address(network: Network, receiver: Receiver) -> String {
    unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(receiver)])
        .unwrap()
        .encode(&network)
}

pub fn address_of(owner: u8) -> String {
    let address = viewing_key(owner).address_at(0u32, Scope::External);
    unified_address(
        Network::Main,
        Receiver::Orchard(address.to_raw_address_bytes()),
    )
}

/// A note in the registry's wallet: its row, and its commitment in hex.
#[derive(Clone, Debug)]
pub struct Received {
    id: i64,
    pub commitment: String,
}

pub enum Send<'a> {
    /// A note with this value and an empty memo.
    Plain(u64),
    /// A Name Note with this memo.
    Name(&'a str),
    /// An ordinary note with this memo typed into it.
    Typed(&'a str),
}

pub const ANCHOR: Send<'static> = Send::Plain(0);

pub struct Wallet {
    file: NamedTempFile,
    connection: Connection,
    registry_key: String,
    notes: u8,
    transactions: i64,
}

impl Wallet {
    /// A wallet that watches the registry, with nothing received yet.
    pub fn empty() -> Self {
        let file = NamedTempFile::new().unwrap();
        let connection = Connection::open(file.path()).unwrap();
        connection.execute_batch(TABLES).unwrap();
        let registry_key = unified_viewing_key(Network::Main, 200);
        let accounts = [
            (1, &unified_viewing_key(Network::Main, 201)),
            (2, &registry_key),
        ];
        for account in accounts {
            connection
                .execute("INSERT INTO accounts VALUES (?1, ?2)", account)
                .unwrap();
        }
        for height in BIRTHDAY..BIRTHDAY + 100 {
            let mut hash = [0; 32];
            hash[0] = height as u8;
            connection
                .execute("INSERT INTO blocks VALUES (?1, ?2)", (height, hash))
                .unwrap();
        }
        Self {
            file,
            connection,
            registry_key,
            notes: 0,
            transactions: 0,
        }
    }

    /// The same, after the registry's first block made this many anchors.
    pub fn with_anchors<const N: usize>() -> (Self, [Received; N]) {
        let mut wallet = Self::empty();
        let anchors = wallet.send(BIRTHDAY, &[], [(); N].map(|()| ANCHOR));
        (wallet, anchors)
    }

    pub fn send<const N: usize>(
        &mut self,
        height: u32,
        spent: &[&Received],
        notes: [Send<'_>; N],
    ) -> [Received; N] {
        self.send_at(height, self.transactions + 1, spent, notes)
    }

    /// Adds a transaction at this place in its block.
    pub fn send_at<const N: usize>(
        &mut self,
        height: u32,
        index: i64,
        spent: &[&Received],
        notes: [Send<'_>; N],
    ) -> [Received; N] {
        self.transactions += 1;
        let transaction = self.transactions;
        self.connection
            .execute(
                "INSERT INTO transactions VALUES (?1, ?2, ?3)",
                (transaction, height, index),
            )
            .unwrap();
        for note in spent {
            self.connection
                .execute(
                    "INSERT INTO ironwood_received_note_spends VALUES (?1, ?2)",
                    (note.id, transaction),
                )
                .unwrap();
        }
        let mut action = 0;
        notes.map(|note| {
            action += 1;
            self.receive(transaction, action, note)
        })
    }

    fn receive(&mut self, transaction: i64, action: i64, sent: Send<'_>) -> Received {
        self.notes += 1;
        let mut rho = [0; 32];
        rho[0] = self.notes;
        let typed_rseed = [self.notes; 32];
        let (value, memo, rseed) = match sent {
            Send::Plain(value) => (value, vec![0xf6], typed_rseed),
            Send::Typed(memo) => (0, memo.into(), typed_rseed),
            Send::Name(text) => {
                let memo = Memo::from_bytes(text.as_bytes()).unwrap();
                let previous = NameNote::parse(&memo).unwrap().prev();
                let previous = previous.unwrap_or(PrevCmx::ZERO);
                let rseed = name_note_rseed(memo.fields().unwrap(), previous.as_bytes());
                (0, memo.as_array().to_vec(), rseed)
            }
        };

        let registry_key = viewing_key(200);
        let recipient = registry_key.address_at(0u32, Scope::External);
        let rho_element = Rho::from_bytes(&rho).unwrap();
        let note = Note::from_parts(
            recipient,
            NoteValue::from_raw(value),
            rho_element,
            RandomSeed::from_bytes(rseed, &rho_element).unwrap(),
            NoteVersion::V3,
        )
        .unwrap();
        let commitment = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        self.connection
            .execute(
                "INSERT INTO ironwood_received_notes (
                    transaction_id, action_index, account_id, diversifier, value, rho, rseed, nf,
                    memo, recipient_key_scope
                 ) VALUES (?1, ?2, 2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
                (
                    transaction,
                    action,
                    recipient.diversifier().as_array(),
                    value,
                    rho,
                    rseed,
                    note.nullifier(&registry_key).to_bytes(),
                    memo,
                ),
            )
            .unwrap();
        Received {
            id: self.connection.last_insert_rowid(),
            commitment: hex::encode(commitment),
        }
    }

    pub fn execute(&self, sql: &str) {
        self.connection.execute(sql, ()).unwrap();
    }

    pub fn list_at(&self, height: u32) -> Result<(VoterList, Vec<LeftOut>), Error> {
        let registry = Registry {
            network: Network::Main,
            viewing_key: &self.registry_key,
            birthday: BIRTHDAY,
        };
        VoterList::from_wallet(self.file.path(), &registry, height)
    }

    /// The list's addresses at this block, when no name is left out.
    pub fn addresses_at(&self, height: u32) -> Vec<String> {
        let (list, left_out) = self.list_at(height).unwrap();
        assert!(left_out.is_empty(), "{left_out:?}");
        list.addresses
    }
}

pub fn claim(name: &str, address: &str) -> String {
    format!("ZNS:claim:{name}:{address}:none:{}", "0".repeat(64))
}

/// Any other action, after this note.
pub fn then(action: &str, name: &str, address: &str, previous: &Received) -> String {
    format!("ZNS:{action}:{name}:{address}:none:{}", previous.commitment)
}
