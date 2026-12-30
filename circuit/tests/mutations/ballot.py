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
ELGAMAL = "src/elgamal.rs"


def unsigned(line):
    return [(MOD, line + "\n", "")]


CHANGES = {
    "the round is not signed": [(MOD, "let mut message = round_id.to_repr().to_vec();",
                                 "let mut message = Vec::new();\n    let _ = round_id;")],
    "the key is not signed": unsigned("    message.extend(randomized_key.to_bytes());"),
    "the answers are not signed": [(MOD, """        for ciphertext in &vote.ciphertexts {
            message.extend(ciphertext.to_bytes());
        }
""", "")],
    "the nullifiers are not signed": unsigned("        message.extend(vote.nullifier.to_repr());"),
    "only the first vote is signed": [(MOD, "    for vote in votes {\n        for ciphertext", "    for vote in votes.iter().take(1) {\n        for ciphertext")],
    "the signature's label is another": [(HASHES, 'b"ZNS_Name_Vote_Sg"', 'b"ZNS_Name_Vote_Sx"')],
    "the signature uses the poll ID's label": [(MOD, ".personal(BALLOT_SIGNATURE_LABEL)",
                                                ".personal(crate::hashes::POLL_ID_LABEL)")],
    "the round is not compared": [(CHECK, "if self.round_id != round.id() {", "if false {")],
    "a ballot need not have a vote for each question": [(CHECK, "if self.votes.len() != round.questions().len() {",
                                                         "if self.votes.len() > round.questions().len() {")],
    "a ciphertext may hold the identity": [(ELGAMAL,
        "non_identity(point.ok_or(ElGamalError::InvalidPoint)?).ok_or(ElGamalError::IdentityPoint)",
        "point.ok_or(ElGamalError::InvalidPoint)")],
    "the proofs are checked with the ciphertexts in another order": [(CHECK,
        "                ciphertexts: vote.ciphertexts,",
        "                ciphertexts: core::array::from_fn(|index| vote.ciphertexts[index ^ 1]),")],
    "the signature is not checked": [(CHECK, ".map_err(|_| BallotError::InvalidSignature)?;", ".ok();")],
    "the proofs are not checked": [(CHECK, """            verifying_key
                .verify(&statement, &vote.proof)
                .map_err(|_| BallotError::InvalidProof)?;""", "            let _ = (verifying_key, &statement);")],
    "only the first proof is checked": [(CHECK, "for (question_number, vote) in (1..).zip(&self.votes) {",
                                         "for (question_number, vote) in (1..).zip(&self.votes).take(1) {")],
    "every vote is checked as question 1": [(CHECK, "                    .poll_id(question_number)\n", "                    .poll_id(1)\n")],
    "a ballot may hold no vote": [(ENCODING, "(is_whole && (1..=MAX_QUESTIONS).contains(&vote_count))",
                                   "(is_whole && (0..=MAX_QUESTIONS).contains(&vote_count))")],
    "a ballot may hold 51 votes": [(ENCODING, "(is_whole && (1..=MAX_QUESTIONS).contains(&vote_count))",
                                    "(is_whole && (1..=MAX_QUESTIONS + 1).contains(&vote_count))")],
    "bytes after a ballot are allowed": [(ENCODING, "(is_whole && (1..=MAX_QUESTIONS).contains(&vote_count))",
                                          "((1..=MAX_QUESTIONS).contains(&vote_count))"),
                                         (ENCODING, "        debug_assert!(unread.is_empty());\n", "")],
    "a vote's nullifier is written before its ciphertexts": [
        (ENCODING, """            for ciphertext in &vote.ciphertexts {
                bytes.extend(ciphertext.to_bytes());
            }
            bytes.extend(vote.nullifier.to_repr());""", """            bytes.extend(vote.nullifier.to_repr());
            for ciphertext in &vote.ciphertexts {
                bytes.extend(ciphertext.to_bytes());
            }"""),
        (ENCODING, "fn read_vote(unread: &mut &[u8]) -> Result<Vote, BallotError> {\n",
                   "fn read_vote(unread: &mut &[u8]) -> Result<Vote, BallotError> {\n    let nullifier = read_field_element(unread)?;\n"),
        (ENCODING, "    let nullifier = read_field_element(unread)?;\n    let proof: [u8; PROOF_SIZE]", "    let proof: [u8; PROOF_SIZE]")],
}

run("circuit", CHANGES, [tests("ballots", "frozen_ballot", "hashes")])
