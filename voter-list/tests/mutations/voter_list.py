#!/usr/bin/env python3
"""Removes one rule of the voter list at a time.

    python3 voter-list/tests/mutations/voter_list.py [name ...]
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tests" / "mutations"))
from runner import cargo_test, run, tests

SNAPSHOT = "src/registry_snapshot.rs"
TREE = "src/voter_tree.rs"

CHANGES = {
    "a name can be registered twice": [(SNAPSHOT,
        "            if orchard_address_by_name.contains_key(&name) {", "            if false {")],
    "voters are in reverse order": [(SNAPSHOT,
        "for (name, orchard_address) in orchard_address_by_name {",
        "for (name, orchard_address) in orchard_address_by_name.into_iter().rev() {")],
    "names are not checked": [(SNAPSHOT, "if !is_valid_name(&name) {", "if false {")],
    "a name can be empty": [(SNAPSHOT, "(1..=MAX_NAME_LENGTH)", "(0..=MAX_NAME_LENGTH)")],
    "a name can be 64 letters": [(SNAPSHOT, "(1..=MAX_NAME_LENGTH)", "(1..=MAX_NAME_LENGTH + 1)")],
    "a name can have capitals": [(SNAPSHOT, "byte.is_ascii_lowercase()", "byte.is_ascii_alphabetic()")],
    "a name can have any character": [(SNAPSHOT,
        "byte.is_ascii_lowercase() || byte.is_ascii_digit()", "byte != b'A'")],
    "a name cannot have digits": [(SNAPSHOT, " || byte.is_ascii_digit()", "")],
    "the network is not checked": [(SNAPSHOT,
        "address.convert_if_network::<OrchardPart>(network)", "address.convert::<OrchardPart>()")],
    "the Sapling part is used": [(SNAPSHOT,
        "if let Receiver::Orchard(bytes) = receiver {", "if let Receiver::Sapling(bytes) = receiver {")],
    "an invalid Orchard part is skipped": [(SNAPSHOT,
        """        Option::from(Address::from_raw_address_bytes(&orchard_bytes))
            .map(|address| Self(Some(address)))
            .ok_or(ConversionError::User(InvalidOrchardPart))""",
        "        Ok(Self(Option::from(Address::from_raw_address_bytes(&orchard_bytes))))")],
    "names that cannot vote are not reported": [(SNAPSHOT,
        "None => snapshot.names_without_orchard_address.push(name),", "None => drop(name),")],
    "a Sapling address is an error": [(SNAPSHOT,
        """    fn try_from_sapling(_: Network, _: [u8; 43]) -> Converted {
        Ok(Self(None))""",
        """    fn try_from_sapling(_: Network, _: [u8; 43]) -> Converted {
        Err(ConversionError::User(InvalidOrchardPart))""")],
    "a transparent address is an error": [(SNAPSHOT,
        """    fn try_from_transparent_p2pkh(_: Network, _: [u8; 20]) -> Converted {
        Ok(Self(None))""",
        """    fn try_from_transparent_p2pkh(_: Network, _: [u8; 20]) -> Converted {
        Err(ConversionError::User(InvalidOrchardPart))""")],
    "a Sprout address is an error": [(SNAPSHOT,
        """    fn try_from_sprout(_: Network, _: [u8; 64]) -> Converted {
        Ok(Self(None))""",
        """    fn try_from_sprout(_: Network, _: [u8; 64]) -> Converted {
        Err(ConversionError::User(InvalidOrchardPart))""")],
    "a pay-to-script address is an error": [(SNAPSHOT,
        """    fn try_from_transparent_p2sh(_: Network, _: [u8; 20]) -> Converted {
        Ok(Self(None))""",
        """    fn try_from_transparent_p2sh(_: Network, _: [u8; 20]) -> Converted {
        Err(ConversionError::User(InvalidOrchardPart))""")],
    "a TEX address is an error": [(SNAPSHOT,
        """    fn try_from_tex(_: Network, _: [u8; 20]) -> Converted {
        Ok(Self(None))""",
        """    fn try_from_tex(_: Network, _: [u8; 20]) -> Converted {
        Err(ConversionError::User(InvalidOrchardPart))""")],
    "an entry ignores the name": [(SNAPSHOT,
        "voter_entry_hash(name_to_field(&self.name), &self.address)",
        "voter_entry_hash(pallas::Base::zero(), &self.address)")],
    "empty subtrees are zero": [(TREE,
        "empty_subtree_by_level[level + 1] = voter_tree_parent(empty_child, empty_child);",
        "empty_subtree_by_level[level + 1] = empty_child;")],
    "a lone slot is paired with itself": [(TREE,
        "pair.get(1).unwrap_or(&empty_subtree_by_level[level])", "pair.get(1).unwrap_or(&pair[0])")],
    "left and right are swapped": [(TREE,
        "voter_tree_parent(pair[0], *right)", "voter_tree_parent(*right, pair[0])")],
    "the root is one level too low": [(TREE,
        "self.slot(VOTER_TREE_DEPTH, 0)", "self.slot(VOTER_TREE_DEPTH - 1, 0)")],
    "a path holds the voter's own slots": [(TREE, "(position >> level) ^ 1", "position >> level")],
    "a path says the voter is first": [(TREE,
        "VoterTreePath::new(position, siblings)", "VoterTreePath::new(0, siblings)")],
    "a path is found for a longer name": [(TREE,
        "voter.name().cmp(name)", "voter.name().cmp(&name[..name.len().min(voter.name().len())])")],
    "one voter too many is allowed": [(TREE, "voters.len() > MAX_VOTERS", "voters.len() > MAX_VOTERS + 1")],
    "a full tree is refused": [(TREE, "voters.len() > MAX_VOTERS", "voters.len() >= MAX_VOTERS")],
}

SLOW = cargo_test("--", "--ignored", "--skip", "rewrite")
run("voter-list", CHANGES, [cargo_test(), SLOW])
