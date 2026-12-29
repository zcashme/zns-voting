#!/usr/bin/env python3
"""Removes one rule of the voter list at a time.

    python3 voter-list/tests/mutations/voter_list.py [name ...]
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tests" / "mutations"))
from runner import cargo_test, run, tests

PART = "src/orchard_part.rs"
TREE = "src/voter_tree.rs"

CHANGES = {
    "the network is not checked": [(TREE, "address.convert_if_network(network)", "address.convert()")],
    "the Sapling part is used": [(PART, "Receiver::Orchard(bytes) => Some(bytes),", "Receiver::Sapling(bytes) => Some(bytes),")],
    "an address that cannot be used is skipped": [(TREE,
        """            let OrchardPart(address) = address.convert_if_network(network).map_err(|reason| {
                VoterListError::UnusableAddress {
                    entry_number,
                    reason,
                }
            })?;""",
        """            let Ok(OrchardPart(address)) = address.convert_if_network(network) else {
                continue;
            };""")],
    "text that is not an address is skipped": [(TREE,
        """            let address =
                ZcashAddress::try_from_encoded(unified_address.as_ref()).map_err(|reason| {
                    VoterListError::UnreadableAddress {
                        entry_number,
                        reason,
                    }
                })?;""",
        """            let Ok(address) = ZcashAddress::try_from_encoded(unified_address.as_ref()) else {
                continue;
            };""")],
    "a missing Orchard part is called invalid": [(PART, "the address has no Orchard part", "the Orchard part is invalid")],
    "an error names the first entry": [(TREE, "write!(formatter, \"entry {entry_number}: {reason}\"),\n            Self::TooMany",
        "write!(formatter, \"entry {}: {reason}\", entry_number * 0),\n            Self::TooMany")],
    "an address can be listed only once": [(TREE, "            addresses.push(address);",
        "            if !addresses.contains(&address) {\n                addresses.push(address);\n            }")],
    "the list is put in another order": [(TREE, "        let mut empty_subtree_by_level =",
        "        addresses.sort_by_key(|address: &Address| address.to_raw_address_bytes());\n        let mut empty_subtree_by_level =")],
    "an entry ignores its number": [(TREE,
        "voter_entry_hash(entry_number, address)", "voter_entry_hash(entry_number * 0, address)")],
    "entries are counted from 1": [(TREE,
        "voter_entry_hash(entry_number, address)", "voter_entry_hash(entry_number + 1, address)")],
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
        "VoterTreePath::new(entry_number, siblings)", "VoterTreePath::new(0, siblings)")],
    "a path is found for a number past the end": [(TREE, "        self.addresses.get(position)?;\n", "")],
    "one voter too many is allowed": [(TREE, "addresses.len() == MAX_VOTERS", "addresses.len() == MAX_VOTERS + 1")],
    "a full tree is refused": [(TREE, "addresses.len() == MAX_VOTERS", "addresses.len() == MAX_VOTERS - 1")],
}

SLOW = cargo_test("--", "--ignored", "--skip", "rewrite")
run("voter-list", CHANGES, [cargo_test(), SLOW])
