#!/usr/bin/env python3
"""Removes one rule of the wallet's voting engine at a time.

    python3 tests/mutations/wallet.py [name ...]
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "tests" / "mutations"))
from runner import cargo_test, run, tests

ELIGIBILITY = "src/eligibility.rs"
VOTE = "src/vote.rs"


CHANGES = {
    "change addresses are not looked at": [(ELIGIBILITY, "[Scope::External, Scope::Internal]", "[Scope::External, Scope::External]")],
    "only change addresses are looked at": [(ELIGIBILITY, "[Scope::External, Scope::Internal]", "[Scope::Internal, Scope::Internal]")],
    "every listed entry is the wallet's": [(ELIGIBILITY, "key.address(address.diversifier()) == *address", "key.address(address.diversifier()) == key.address(address.diversifier())")],
    "an entry must be at both kinds of address": [(ELIGIBILITY, "        .any(|key|", "        .all(|key|")],
    "only the first part of the list is searched": [(ELIGIBILITY, "            .chunks(share)\n", "            .chunks(share)\n            .take(1)\n")],
    "the list is not compared with the round": [(VOTE, "voter.voter_list_root() != round_root", "false")],
    "the answer is not checked before proving": [(VOTE, """        round
            .check_answer(choice.question_number, choice.option_index)
            .map_err(answer_error)?;
""", "")],
    "the mask is always the same": [(VOTE, "let randomizer = pallas::Scalar::random(&mut rng);", "let randomizer = pallas::Scalar::from(7);")],
    "every ballot is proven for question 1": [(VOTE, ".poll_id(choice.question_number)", ".poll_id(choice.question_number.min(1))")],
    "the answer sent is always the first option": [(VOTE, "option_index: choice.option_index,", "option_index: 0,")],
    "the question sent is always the first": [(VOTE, "question_number: choice.question_number,", "question_number: 1,")],
    "signatures are not checked in the wallet": [(VOTE, ".map_err(|_| VoteError::InvalidSignature)?;", ".ok();")],
    "a mask is printed": [(VOTE, 'formatter.write_str("SigningRequest(hidden)")', 'write!(formatter, "SigningRequest({:?})", self.randomizer)')],
}

run(".", CHANGES, [tests("eligibility", "voting")])
