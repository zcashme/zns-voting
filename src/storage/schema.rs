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
    position    INTEGER NOT NULL,
    address     BLOB NOT NULL,
    siblings    BLOB NOT NULL,
    PRIMARY KEY (round_id, account_id, position)
);
CREATE TABLE IF NOT EXISTS ballot_intent (
    round_id        BLOB NOT NULL,
    account_id      TEXT NOT NULL,
    question_number INTEGER NOT NULL,
    choice          INTEGER,
    PRIMARY KEY (round_id, account_id, question_number)
);
CREATE TABLE IF NOT EXISTS ballot (
    ballot_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    round_id        BLOB NOT NULL,
    account_id      TEXT NOT NULL,
    entry_number    INTEGER NOT NULL,
    question_number INTEGER NOT NULL,
    option_index    INTEGER NOT NULL,
    nullifier       BLOB NOT NULL,
    stage           INTEGER NOT NULL,
    refusal         INTEGER,
    proven_ballot   BLOB NOT NULL,
    signed_ballot   BLOB,
    UNIQUE (round_id, account_id, entry_number, question_number)
);
";
