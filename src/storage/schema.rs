/// Saved in every file. Raise it with every change to the tables.
pub(super) const VERSION: i64 = 1;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS round_account (
    round_id            BLOB NOT NULL,
    account_id          TEXT NOT NULL,
    viewing_key         BLOB NOT NULL,
    voter_list_status   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (round_id, account_id)
);
CREATE TABLE IF NOT EXISTS owned_voter (
    round_id    BLOB NOT NULL,
    account_id  TEXT NOT NULL,
    name        TEXT NOT NULL,
    address     BLOB NOT NULL,
    position    INTEGER NOT NULL,
    siblings    BLOB NOT NULL,
    PRIMARY KEY (round_id, account_id, name)
);
CREATE TABLE IF NOT EXISTS ballot_intent (
    round_id        BLOB NOT NULL,
    account_id      TEXT NOT NULL,
    voter_name      TEXT NOT NULL,
    question_number INTEGER NOT NULL,
    choice          INTEGER,
    PRIMARY KEY (round_id, account_id, voter_name, question_number)
);
CREATE TABLE IF NOT EXISTS vote_batch (
    batch_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    round_id     BLOB NOT NULL,
    account_id   TEXT NOT NULL,
    voter_name   TEXT NOT NULL,
    stage        INTEGER NOT NULL,
    refusal      INTEGER,
    proven_votes BLOB NOT NULL,
    signed_batch BLOB
);
CREATE TABLE IF NOT EXISTS batch_vote (
    batch_id        INTEGER NOT NULL REFERENCES vote_batch (batch_id) ON DELETE CASCADE,
    place           INTEGER NOT NULL,
    name            TEXT NOT NULL,
    question_number INTEGER NOT NULL,
    option_index    INTEGER NOT NULL,
    nullifier       BLOB NOT NULL,
    PRIMARY KEY (batch_id, place)
);
";
