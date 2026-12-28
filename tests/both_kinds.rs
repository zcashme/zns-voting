//! A wallet that depends on `zns-voting` alone reaches both kinds of voting from one file.
#![cfg(feature = "coinholder")]

use zns_voting::zcash_voting;
use zns_voting::{BallotIntent, Decision, VotingDb};

#[test]
fn both_kinds_of_voting_come_from_one_dependency() {
    let name_vote = BallotIntent {
        question_number: 1,
        decision: Decision::Choice(0),
    };
    let coinholder_vote = zcash_voting::BallotIntent {
        proposal_id: 1,
        decision: zcash_voting::session::Decision::Choice(0),
    };
    assert_eq!(name_vote.question_number, coinholder_vote.proposal_id);

    VotingDb::open_in_memory().unwrap();
    zcash_voting::round::VotingDb::open(":memory:").unwrap();
}
