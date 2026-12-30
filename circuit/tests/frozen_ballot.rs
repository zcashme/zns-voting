mod support;

use std::{fs, path::PathBuf};

use support::{ballots::*, fixtures::*, rounds::*};
use zns_voting_circuit::{ballot::Ballot, name_vote::NameVoteWitness, poll::Round};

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

fn alices_nullifier(
    voter_list: &VoterList,
    round: &Round,
    question_number: u32,
) -> zns_voting_circuit::backend::pasta_curves::pallas::Base {
    let witness: NameVoteWitness = voter_list.witness(&alice(), 0);
    let poll_id = round.poll_id(question_number).unwrap();
    witness.statement(poll_id).unwrap().nullifier
}

/// One ballot was made on the standard crates and one on Zakura. Each backend must accept what
/// the other made.
#[test]
fn saved_ballots_from_both_backends_still_count() {
    let (voter_list, round) = poll();
    let saved_ballots = [
        ("alices_ballot.bin", 1, 1),
        ("alices_ballot_made_on_zakura.bin", 2, 0),
    ];
    for (file, question_number, option_index) in saved_ballots {
        let saved = fs::read(frozen_file(file)).unwrap();
        let ballot = Ballot::from_bytes(&saved).unwrap();
        assert_eq!(ballot.to_bytes().as_slice(), saved, "{file}");
        assert_eq!(
            ballot.check(&round, &ea_pk(), verifying_key()),
            Ok(alices_nullifier(&voter_list, &round, question_number)),
            "{file}"
        );
        assert_eq!(ballot.fields.question_number, question_number);
        assert_eq!(
            decrypt(&ballot.fields.ciphertexts),
            bits_of(Some(option_index)),
            "{file}"
        );
    }
}

#[cfg(feature = "zakura")]
#[test]
#[ignore = "overwrites the frozen file"]
fn rewrite_the_ballot_made_on_zakura() {
    let (voter_list, round) = poll();
    let ballot = prove_vote(&voter_list, &alice(), 0, &round, 2, 0).ballot(&round);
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
    let ballot = prove_vote(&voter_list, &alice(), 0, &round, 1, 1).ballot(&round);
    fs::write(frozen_file("alices_ballot.bin"), ballot.to_bytes()).unwrap();
}
