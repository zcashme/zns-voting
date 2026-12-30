#!/usr/bin/env python3
"""Removes one rule of the wallet's voting engine at a time.

    python3 tests/mutations/wallet.py [name ...]
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "tests" / "mutations"))
from runner import cargo_test, run, tests

ELIGIBILITY = "src/eligibility.rs"
VOTE = "src/vote.rs"
STAND_IN = "src/stand_in_server.rs"


# Whatever key makes the ballot's first ciphertext an encryption of 1 with randomness 1.
BALLOT_KEY = """fn ballot_key(ballot: &Ballot) -> EaPk {
    let generator = pallas::Point::from(elgamal::generator());
    let point = pallas::Point::from(ballot.votes[0].ciphertexts[0].c2()) - generator;
    EaPk::from_bytes(point.to_affine().to_bytes()).unwrap_or(EaPk::from_bytes(generator.to_affine().to_bytes()).unwrap())
}

"""


CHANGES = {
    "change addresses are not looked at": [(ELIGIBILITY, "[Scope::External, Scope::Internal]", "[Scope::External, Scope::External]")],
    "only change addresses are looked at": [(ELIGIBILITY, "[Scope::External, Scope::Internal]", "[Scope::Internal, Scope::Internal]")],
    "every listed entry is the wallet's": [(ELIGIBILITY, "key.address(address.diversifier()) == *address", "key.address(address.diversifier()) == key.address(address.diversifier())")],
    "an entry must be at both kinds of address": [(ELIGIBILITY, "        .any(|key|", "        .all(|key|")],
    "only the first part of the list is searched": [(ELIGIBILITY, "            .chunks(share)\n", "            .chunks(share)\n            .take(1)\n")],
    "the list is not compared with the round": [(VOTE, "voter.voter_list_root() != round_root", "false")],
    "the answers are not checked before proving": [(VOTE, """                round
                    .check_answer(question_number, *option_index)
                    .map_err(|_| VoteError::NoSuchOption)?;
""", "                let _ = (question_number, option_index);\n")],
    "a ballot is proven for too few answers": [(VOTE, "if answers.len() != round.questions().len() {", "if answers.len() > round.questions().len() {")],
    "the mask is always the same": [(VOTE, "let randomizer = pallas::Scalar::random(&mut rng);", "let randomizer = pallas::Scalar::from(7);")],
    "every vote is proven for question 1": [(VOTE, "                .poll_id(question_number)\n", "                .poll_id(1)\n")],
    "every answer sent is the first option": [(VOTE, "HiddenVote::new(*ea_pk, *answer, &mut rng)", "HiddenVote::new(*ea_pk, Some(0), &mut rng)")],
    "no answer is sent": [(VOTE, "HiddenVote::new(*ea_pk, *answer, &mut rng)", "HiddenVote::new(*ea_pk, None, &mut rng)")],
    "each vote is proven with a key of its own": [(VOTE, "                randomizer,\n                vote,\n", "                pallas::Scalar::random(&mut rng),\n                vote,\n")],
    "signatures are not checked in the wallet": [(VOTE, ".map_err(|_| VoteError::InvalidSignature)?;", ".ok();")],
    "the stand-in server adds no ciphertext": [(STAND_IN, "                total.add(ciphertext);", "                let _ = (&total, ciphertext);")],
    "the stand-in server counts only a ballot's first vote": [(STAND_IN, "state.totals.iter_mut().zip(&ballot.votes)", "state.totals.iter_mut().zip(&ballot.votes).take(1)")],
    "the stand-in server counts a ballot with a used nullifier": [(STAND_IN, "if nullifiers.iter().any(is_used) {", "if false {")],
    "the stand-in server counts options a question lacks": [(STAND_IN, "vec![EncryptedTotal::default(); question.options().len()]",
                                                             "vec![EncryptedTotal::default(); 8]")],
    "the stand-in server checks ballots against another key": [(STAND_IN, "ballot.check(&self.round, &self.ea_pk, &self.verifying_key)",
                                                                "ballot.check(&self.round, &ballot_key(&ballot), &self.verifying_key)"),
                                                               (STAND_IN, "impl fmt::Debug for StandInServer {", BALLOT_KEY + "impl fmt::Debug for StandInServer {")],
    "a mask is printed": [(VOTE, 'formatter.write_str("SigningRequest(hidden)")', 'write!(formatter, "SigningRequest({:?})", self.randomizer)')],
}

run(".", CHANGES, [tests("eligibility", "voting", "encrypted_votes")])
