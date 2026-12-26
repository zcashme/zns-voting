#!/usr/bin/env python3
"""Removes one rule of a ballot at a time.

    python3 circuit/tests/mutations/ballot.py [name ...]
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tests" / "mutations"))
from runner import cargo_test, run, tests

MOD = "src/ballot/mod.rs"
CHECK = "src/ballot/check.rs"
ENCODING = "src/ballot/encoding.rs"
HASHES = "src/hashes.rs"


def unsigned(line):
    return [(MOD, line + "\n", "")]


CHANGES = {
    "the round is not signed": [(MOD, "let mut message = round_id.to_repr().to_vec();",
                                 "let mut message = Vec::new();\n    let _ = round_id;")],
    "the number of votes is not signed": unsigned("    message.extend(vote_count(votes.len()).to_le_bytes());"),
    "a vote's place is not signed": unsigned("        message.extend(vote_count(index).to_le_bytes());"),
    "the question is not signed": unsigned("        message.extend(vote.question_number.to_le_bytes());"),
    "the answer is not signed": unsigned("        message.extend(vote.option_index.to_le_bytes());"),
    "the nullifier is not signed": unsigned("        message.extend(vote.nullifier.to_repr());"),
    "the key is not signed": unsigned("        message.extend(vote.randomized_key.to_bytes());"),
    "the signature's label is another": [(HASHES, 'b"ZNS_Name_Vote_Sg"', 'b"ZNS_Name_Vote_Sx"')],
    "the signature uses the poll ID's label": [(MOD, ".personal(BALLOT_SIGNATURE_LABEL)",
                                                ".personal(crate::hashes::POLL_ID_LABEL)")],
    "a batch can be empty": [(MOD, "if votes.is_empty() {", "if false {")],
    "a batch can have 51 votes": [(MOD, "votes.len() > MAX_BATCH_VOTES", "votes.len() > MAX_BATCH_VOTES + 1")],
    "a batch cannot have 50 votes": [(MOD, "votes.len() > MAX_BATCH_VOTES", "votes.len() >= MAX_BATCH_VOTES")],
    "a batch can repeat a nullifier": [(MOD, "if nullifiers.windows(2).any(|pair| pair[0] == pair[1]) {", "if false {")],
    "the round is not compared": [(CHECK, "if round_id != round.id() {", "if false {")],
    "the answer is not checked": [(CHECK, """    round
        .check_answer(fields.question_number, fields.option_index)
        .map_err(answer_error)?;
""", "")],
    "the signature is not checked": [(CHECK, ".map_err(|_| BallotError::InvalidSignature)?;", ".ok();")],
    "the proof is not checked": [(CHECK, """    verifying_key
        .verify(&statement, &vote.proof)
        .map_err(|_| BallotError::InvalidProof)""", "    let _ = (verifying_key, statement);\n    Ok(())")],
    "every vote is checked as question 1": [(CHECK, "        .poll_id(fields.question_number)\n", "        .poll_id(fields.question_number.min(1))\n")],
    "only the first vote of a batch is checked": [(CHECK, "    for vote in votes {", "    for vote in votes.iter().take(1) {")],
    "only the first vote of a batch is signed": [(CHECK, "votes.iter().map(|vote| vote.fields.clone()).collect();",
                                                  "votes.iter().take(1).map(|vote| vote.fields.clone()).collect();")],
    "nullifiers come back in reverse": [(CHECK, "Ok(votes.iter().map(|vote| vote.fields.nullifier).collect())",
                                         "Ok(votes.iter().rev().map(|vote| vote.fields.nullifier).collect())")],
    "bytes after a ballot are allowed": [(ENCODING, "    if unread.is_empty() {", "    if true {")],
    "a batch's count is not compared with its length": [(ENCODING, "if unread.len() != vote_count.saturating_mul(VOTE_SIZE) {", "if false {")],
    "the question and the answer are written the other way round": [
        (ENCODING, """    bytes.extend(vote.fields.question_number.to_le_bytes());
    bytes.extend(vote.fields.option_index.to_le_bytes());""", """    bytes.extend(vote.fields.option_index.to_le_bytes());
    bytes.extend(vote.fields.question_number.to_le_bytes());"""),
        (ENCODING, """        question_number: read_number(unread)?,
        option_index: read_number(unread)?,""", """        option_index: read_number(unread)?,
        question_number: read_number(unread)?,""")],
}

run("circuit", CHANGES, [tests("ballots", "ballot_batches", "frozen_ballot", "hashes")])
