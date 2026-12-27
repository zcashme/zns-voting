mod support;

use std::{fmt::Write, fs, path::Path};

use support::*;
use zns_voter_list::backend::pasta_curves::{
    arithmetic::CurveAffine,
    group::{ff::PrimeField, Curve},
    pallas,
};
use zns_voter_list::{
    backend::{diversified_base, transmission_key, transmission_point},
    VoterTree,
};
use zns_voting_circuit::hashes::name_to_field;

const LEAN_FILE: &str = "../lean/NameVote/VoterList.lean";
const BLOCK_START: &str = "-- BEGIN numbers from the Rust";
const BLOCK_END: &str = "-- END numbers from the Rust";

fn decimal(element: pallas::Base) -> String {
    let mut digits = vec![0u8];
    for byte in element.to_repr().iter().rev() {
        let mut carry = u32::from(*byte);
        for digit in &mut digits {
            let value = u32::from(*digit) * 256 + carry;
            *digit = (value % 10) as u8;
            carry = value / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    let digits = digits.iter().rev();
    digits.map(|digit| char::from(b'0' + digit)).collect()
}

fn lean_point(point: pallas::Point) -> String {
    let coordinates = point.to_affine().coordinates().unwrap();
    format!(
        "{{ x := {}, y := {} }}",
        decimal(*coordinates.x()),
        decimal(*coordinates.y())
    )
}

fn lean_voters(tree: &VoterTree) -> String {
    let mut voters = String::new();
    for voter in tree.voters() {
        writeln!(
            voters,
            "  {{ name := {}\n    diversifiedBase := {}\n    transmissionKey := {} }},",
            decimal(name_to_field(voter.name())),
            lean_point(*diversified_base(voter.address())),
            lean_point(*transmission_point(&transmission_key(voter.address()))),
        )
        .unwrap();
    }
    voters.trim_end_matches(",\n").to_string()
}

/// Five voters, so that three levels of the tree have a slot with no right neighbour.
fn numbers_for_lean() -> String {
    let five_voters = voter_tree(&[
        ("alice", 1),
        ("alice2", 1),
        ("bob", 2),
        ("carol", 3),
        ("dave", 2),
    ]);
    let one_voter = voter_tree(&[("alice", 1)]);
    let no_voters = voter_tree(&[]);
    format!(
        "def Conformance.fiveVoters : List (VoterEntry Fp) := [\n{}]\n\n\
         #guard builtRoot Conformance.fiveVoters =\n  {}\n\
         #guard builtRoot (Conformance.fiveVoters.take 1) =\n  {}\n\
         #guard builtRoot [] =\n  {}\n",
        lean_voters(&five_voters),
        decimal(five_voters.root()),
        decimal(one_voter.root()),
        decimal(no_voters.root()),
    )
}

fn block_in(lean_source: &str) -> (usize, usize) {
    let start = lean_source.find(BLOCK_START).unwrap();
    let start = start + lean_source[start..].find('\n').unwrap() + 1;
    (start, lean_source.find(BLOCK_END).unwrap())
}

#[test]
fn the_lean_proof_checks_the_roots_this_crate_builds() {
    let lean_source = fs::read_to_string(Path::new(LEAN_FILE)).unwrap();
    let (start, end) = block_in(&lean_source);
    assert_eq!(&lean_source[start..end], numbers_for_lean());
}

#[test]
#[ignore = "overwrites the numbers in the Lean file"]
fn rewrite_the_numbers_in_the_lean_file() {
    let lean_source = fs::read_to_string(Path::new(LEAN_FILE)).unwrap();
    let (start, end) = block_in(&lean_source);
    let rewritten = [
        &lean_source[..start],
        &numbers_for_lean(),
        &lean_source[end..],
    ]
    .concat();
    fs::write(Path::new(LEAN_FILE), rewritten).unwrap();
}
