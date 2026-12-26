#!/usr/bin/env python3
"""Removes one rule of a round at a time.

    python3 circuit/tests/mutations/round.py [name ...]
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tests" / "mutations"))
from runner import cargo_test, run, tests

POLL = "src/poll.rs"
HASHES = "src/hashes.rs"


def without(line):
    return [(POLL, line + "\n", "")]


def never(condition):
    return [(POLL, f"if {condition} {{", "if false {")]


CHANGES = {
    "the chain ID is not in the ID": without("        write_text(&mut bytes, &setup.chain_id);"),
    "the creation height is not in the ID": without("        bytes.extend(setup.creation_height.to_le_bytes());"),
    "the snapshot height is not in the ID": without("        bytes.extend(setup.snapshot_height.to_le_bytes());"),
    "the snapshot block hash is not in the ID": without("        bytes.extend(setup.snapshot_block_hash);"),
    "the voter list root is not in the ID": without("        bytes.extend(setup.voter_list_root.to_repr());"),
    "the end time is not in the ID": without("        bytes.extend(setup.end_time.to_le_bytes());"),
    "the round's title is not in the ID": without("        write_text(&mut bytes, &setup.title);"),
    "the round's description is not in the ID": without("        write_text(&mut bytes, &setup.description);"),
    "the round's link is not in the ID": without("        write_text(&mut bytes, &setup.discussion_url);"),
    "the number of questions is not in the ID": without("        write_count(&mut bytes, self.questions.len());"),
    "a question's title is not in the ID": without("            write_text(&mut bytes, &question.title);"),
    "a question's description is not in the ID": without("            write_text(&mut bytes, &question.description);"),
    "a question's link is not in the ID": without("            write_text(&mut bytes, &question.discussion_url);"),
    "the number of options is not in the ID": without("            write_count(&mut bytes, question.options.len());"),
    "an option's label is not in the ID": without("                write_text(&mut bytes, &option.label);"),
    "an option's description is not in the ID": without("                write_text(&mut bytes, &option.description);"),
    "only the first question is in the ID": [(POLL, "for question in &self.questions {", "for question in self.questions.iter().take(1) {")],
    "only the first option is in the ID": [(POLL, "for option in &question.options {", "for option in question.options.iter().take(1) {")],
    "text has no length before it": without("    write_count(bytes, text.len());"),
    "a poll ID ignores the question number": without("        bytes.extend(question_number.to_le_bytes());"),
    "a poll ID ignores the round": [(POLL, "let mut bytes = self.id().to_repr().to_vec();", "let mut bytes = Vec::new();")],
    "a poll ID uses the round's label": [(POLL, "hash_to_field(POLL_ID_LABEL, &bytes)", "hash_to_field(ROUND_LABEL, &bytes)")],
    "a round ID uses the poll ID's label": [(POLL, "hash_to_field(ROUND_LABEL, &bytes)", "hash_to_field(POLL_ID_LABEL, &bytes)")],
    "the round's label is another": [(HASHES, 'b"ZNS_Name_Vote_Rd"', 'b"ZNS_Name_Vote_Rx"')],
    "the poll ID's label is another": [(HASHES, 'b"ZNS_Name_Vote_Id"', 'b"ZNS_Name_Vote_Ix"')],
    "any question number has a poll ID": without("        self.question(question_number)?;"),
    "questions are numbered from 0": [(POLL, "            .checked_sub(1)\n", "            .checked_sub(0)\n")],
    "an option's label can be empty": never("label.is_empty()"),
    "an option's label can be any text": never("!label.is_ascii()"),
    "a question's title can be empty": never("title.is_empty()"),
    "a question can have one option": [(POLL, "options.len() < MIN_OPTIONS", "options.len() < MIN_OPTIONS - 1")],
    "a question cannot have two options": [(POLL, "options.len() < MIN_OPTIONS", "options.len() <= MIN_OPTIONS")],
    "a question can have nine options": [(POLL, "options.len() > MAX_OPTIONS", "options.len() > MAX_OPTIONS + 1")],
    "a question cannot have eight options": [(POLL, "options.len() > MAX_OPTIONS", "options.len() >= MAX_OPTIONS")],
    "a round can name no chain": never("setup.chain_id.is_empty()"),
    "a round can have no questions": never("questions.is_empty()"),
    "a round can have 51 questions": [(POLL, "questions.len() > MAX_QUESTIONS", "questions.len() > MAX_QUESTIONS + 1")],
    "a round cannot have 50 questions": [(POLL, "questions.len() > MAX_QUESTIONS", "questions.len() >= MAX_QUESTIONS")],
    "an answer can be one past the last option": [(POLL, "option_index as usize >= question.options.len()", "option_index as usize > question.options.len()")],
    "the last option is not an answer": [(POLL, "option_index as usize >= question.options.len()", "option_index as usize + 1 >= question.options.len()")],
    "any answer is accepted": never("option_index as usize >= question.options.len()"),
}

run("circuit", CHANGES, [tests("rounds", "frozen_round", "hashes")])
