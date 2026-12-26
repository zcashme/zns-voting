mod support;

use std::{fs, path::PathBuf};

use support::{ballots::*, fixtures::*, rounds::*};
use zns_voting_circuit::{
    ballot::{Ballot, BallotBatch},
    name_vote::NameVoteWitness,
    poll::Round,
};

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

#[test]
fn a_saved_ballot_still_counts() {
    let (voter_list, round) = poll();
    let saved = fs::read(frozen_file("alices_ballot.bin")).unwrap();
    let ballot = Ballot::from_bytes(&saved).unwrap();
    assert_eq!(ballot.to_bytes().as_slice(), saved);
    assert_eq!(
        ballot.check(&round, verifying_key()),
        Ok(alices_nullifier(&voter_list, &round, 1))
    );
    assert_eq!(ballot.vote.fields.option_index, 1);
}

#[test]
fn a_saved_batch_still_counts() {
    let (voter_list, round) = poll();
    let saved = fs::read(frozen_file("alices_batch.bin")).unwrap();
    let batch = BallotBatch::from_bytes(&saved).unwrap();
    assert_eq!(batch.to_bytes(), saved);
    let expected =
        [1, 2, 3].map(|question_number| alices_nullifier(&voter_list, &round, question_number));
    assert_eq!(batch.check(&round, verifying_key()), Ok(expected.to_vec()));
}

/// The two files above were made on the standard crates, this one on Zakura. Each backend must
/// accept what the other made.
#[test]
fn a_ballot_made_on_zakura_still_counts() {
    let (voter_list, round) = poll();
    let saved = fs::read(frozen_file("alices_ballot_made_on_zakura.bin")).unwrap();
    let ballot = Ballot::from_bytes(&saved).unwrap();
    assert_eq!(
        ballot.check(&round, verifying_key()),
        Ok(alices_nullifier(&voter_list, &round, 2))
    );
}

#[cfg(feature = "zakura")]
#[test]
#[ignore = "overwrites the frozen file"]
fn rewrite_the_ballot_made_on_zakura() {
    let (voter_list, round) = poll();
    let ballot = prove_vote(&voter_list, &alice(), 0, &round, 2, 0).into_ballot(&round);
    fs::write(
        frozen_file("alices_ballot_made_on_zakura.bin"),
        ballot.to_bytes(),
    )
    .unwrap();
}

#[cfg(feature = "lrz")]
#[test]
#[ignore = "overwrites the frozen files"]
fn rewrite_frozen_ballots() {
    let (voter_list, round) = poll();
    let vote = |question_number, option_index| {
        prove_vote(
            &voter_list,
            &alice(),
            0,
            &round,
            question_number,
            option_index,
        )
    };
    let ballot = vote(1, 1).into_ballot(&round);
    fs::write(frozen_file("alices_ballot.bin"), ballot.to_bytes()).unwrap();
    let batch = batch(&round, &[vote(1, 1), vote(2, 0), vote(3, 3)]);
    fs::write(frozen_file("alices_batch.bin"), batch.to_bytes()).unwrap();
}
