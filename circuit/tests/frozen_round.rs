mod support;

use std::{fs, path::PathBuf};

use support::rounds::*;
use zns_voting_circuit::backend::pasta_curves::{group::ff::PrimeField, pallas};

fn frozen_file() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/frozen/round.txt")
}

fn hex(id: pallas::Base) -> String {
    let bytes = id.to_repr();
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The example round's IDs. The round itself is `support::rounds::example_round`.
fn ids() -> String {
    let round = example_round(pallas::Base::from(77));
    let mut ids = format!("round {}\n", hex(round.id()));
    for question_number in 1..=round.questions().len() as u32 {
        let poll_id = round.poll_id(question_number).unwrap();
        ids += &format!("question {question_number} {}\n", hex(poll_id));
    }
    ids
}

#[test]
fn the_example_round_still_has_its_saved_ids() {
    assert_eq!(ids(), fs::read_to_string(frozen_file()).unwrap());
}

#[test]
#[ignore = "overwrites the frozen file"]
fn rewrite_frozen_round() {
    fs::write(frozen_file(), ids()).unwrap();
}
