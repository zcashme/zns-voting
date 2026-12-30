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
    "the question is not signed": unsigned("    message.extend(vote.question_number.to_le_bytes());"),
    "the answer is not signed": [(MOD, """    for ciphertext in &vote.ciphertexts {
        message.extend(ciphertext.to_bytes());
    }
""", "")],
    "the nullifier is not signed": unsigned("    message.extend(vote.nullifier.to_repr());"),
    "the key is not signed": unsigned("    message.extend(vote.randomized_key.to_bytes());"),
    "the signature's label is another": [(HASHES, 'b"ZNS_Name_Vote_Sg"', 'b"ZNS_Name_Vote_Sx"')],
    "the signature uses the poll ID's label": [(MOD, ".personal(BALLOT_SIGNATURE_LABEL)",
                                                ".personal(crate::hashes::POLL_ID_LABEL)")],
    "the round is not compared": [(CHECK, "if self.round_id != round.id() {", "if false {")],
    "a ciphertext may hold the identity": [(ELGAMAL,
        "non_identity(point.ok_or(ElGamalError::InvalidPoint)?).ok_or(ElGamalError::IdentityPoint)",
        "point.ok_or(ElGamalError::InvalidPoint)")],
    "the proof is checked with the ciphertexts in another order": [(CHECK,
        "            ciphertexts: fields.ciphertexts,",
        "            ciphertexts: core::array::from_fn(|index| fields.ciphertexts[index ^ 1]),")],
    "the signature is not checked": [(CHECK, ".map_err(|_| BallotError::InvalidSignature)?;", ".ok();")],
    "the proof is not checked": [(CHECK, """        verifying_key
            .verify(&statement, &self.proof)
            .map_err(|_| BallotError::InvalidProof)?;""", "        let _ = (verifying_key, statement);")],
    "every vote is checked as question 1": [(CHECK, "            .poll_id(fields.question_number)\n", "            .poll_id(fields.question_number.min(1))\n")],
    "bytes after a ballot are allowed": [(ENCODING, "if !unread.is_empty() {", "if false {")],
    "the question and the answer are written the other way round": [
        (ENCODING, """        bytes.extend(self.fields.question_number.to_le_bytes());
        for ciphertext in &self.fields.ciphertexts {
            bytes.extend(ciphertext.to_bytes());
        }""", """        for ciphertext in &self.fields.ciphertexts {
            bytes.extend(ciphertext.to_bytes());
        }
        bytes.extend(self.fields.question_number.to_le_bytes());"""),
        (ENCODING, """        question_number: read_number(unread)?,
        ciphertexts: read_ciphertexts(unread)?,""", """        ciphertexts: read_ciphertexts(unread)?,
        question_number: read_number(unread)?,""")],
}

run("circuit", CHANGES, [tests("ballots", "frozen_ballot", "hashes")])
