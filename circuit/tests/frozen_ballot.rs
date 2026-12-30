mod support;

use std::{fs, path::PathBuf};

use support::{ballots::*, fixtures::*, rounds::*};
use zns_voting_circuit::backend::pasta_curves::pallas;
use zns_voting_circuit::{ballot::Ballot, poll::Round};

fn frozen_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/frozen")
        .join(name)
}

fn poll() -> (VoterList, Round) {
    let voter_list = VoterList::example();
    let round = example_round(voter_list.root());
    (voter_list, round)
}

/// Alice's nullifier for each question of the round.
fn alices_nullifiers(voter_list: &VoterList, round: &Round) -> Vec<pallas::Base> {
    let witness = voter_list.witness(&alice(), 0);
    let question_numbers = 1..=round.questions().len() as u32;
    question_numbers
        .map(|question_number| {
            let poll_id = round.poll_id(question_number).unwrap();
            witness.statement(poll_id).unwrap().nullifier
        })
        .collect()
}

const ANSWERS_MADE_ON_LRZ: [Option<u32>; 3] = [Some(1), None, Some(3)];
const ANSWERS_MADE_ON_ZAKURA: [Option<u32>; 3] = [Some(0), Some(2), None];

/// One ballot was made on the standard crates and one on Zakura. Each backend must accept what
/// the other made.
#[test]
fn saved_ballots_from_both_backends_still_count() {
    let (voter_list, round) = poll();
    let saved_ballots = [
        ("alices_ballot.bin", ANSWERS_MADE_ON_LRZ),
        ("alices_ballot_made_on_zakura.bin", ANSWERS_MADE_ON_ZAKURA),
    ];
    for (file, answers) in saved_ballots {
        let saved = fs::read(frozen_file(file)).unwrap();
        let ballot = Ballot::from_bytes(&saved).unwrap();
        assert_eq!(ballot.to_bytes(), saved, "{file}");
        assert_eq!(
            ballot.check(&round, &ea_pk(), verifying_key()),
            Ok(alices_nullifiers(&voter_list, &round)),
            "{file}"
        );
        for (vote, answer) in ballot.votes.iter().zip(answers) {
            assert_eq!(decrypt(&vote.ciphertexts), bits_of(answer), "{file}");
        }
    }
}

#[cfg(feature = "zakura")]
#[test]
#[ignore = "overwrites the frozen file"]
fn rewrite_the_ballot_made_on_zakura() {
    let (voter_list, round) = poll();
    let ballot =
        prove_ballot(&voter_list, &alice(), 0, &round, &ANSWERS_MADE_ON_ZAKURA).ballot(&round);
    fs::write(
        frozen_file("alices_ballot_made_on_zakura.bin"),
        ballot.to_bytes(),
    )
    .unwrap();
}

#[cfg(feature = "lrz")]
#[test]
#[ignore = "overwrites the frozen file"]
fn rewrite_the_ballot_made_on_lrz() {
    let (voter_list, round) = poll();
    let ballot =
        prove_ballot(&voter_list, &alice(), 0, &round, &ANSWERS_MADE_ON_LRZ).ballot(&round);
    fs::write(frozen_file("alices_ballot.bin"), ballot.to_bytes()).unwrap();
}
