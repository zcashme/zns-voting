mod support;

use support::*;
use zns_voting::backend::pasta_curves::pallas;
use zns_voting::{
    ballot::{Ballot, BallotBatch, BallotError},
    eligibility::owned_voters,
    poll::Round,
    vote::{Choice, ProvenVotes, VoteError},
    voter_list::VoterTree,
};

fn choice(name: &str, question_number: u32, option_index: u32) -> Choice<'_> {
    Choice {
        name,
        question_number,
        option_index,
    }
}

struct Poll {
    voter_tree: VoterTree,
    round: Round,
}

impl Poll {
    fn new() -> Self {
        let voter_tree = example_voter_tree();
        let round = example_round(&voter_tree);
        Self { voter_tree, round }
    }

    fn prove(&self, wallet: &Wallet, choices: &[Choice<'_>]) -> Result<ProvenVotes, VoteError> {
        ProvenVotes::prove(
            &wallet.viewing_key(),
            &owned_voters(&wallet.viewing_key(), &self.voter_tree),
            &self.round,
            choices,
            proving_key(),
            system_rng(),
        )
    }

    fn ballot(&self, wallet: &Wallet, choice: Choice<'_>) -> Ballot {
        let proven = self.prove(wallet, &[choice]).unwrap();
        let signature = wallet.sign(&proven.signing_requests()[0]);
        proven.into_ballot(signature).unwrap()
    }

    fn batch(&self, wallet: &Wallet, choices: &[Choice<'_>]) -> BallotBatch {
        let proven = self.prove(wallet, choices).unwrap();
        let signatures = wallet.sign_all(&proven.signing_requests());
        proven.into_batch(&signatures).unwrap()
    }

    fn refusal(&self, wallet: &Wallet, choices: &[Choice<'_>]) -> VoteError {
        self.prove(wallet, choices).unwrap_err()
    }
}

#[test]
fn a_ballot_made_by_the_wallet_counts() {
    let poll = Poll::new();
    for (wallet, name) in [
        (alice(), "alice"),
        (alice(), "alice2"),
        (alice(), "carol"),
        (bob(), "bob"),
    ] {
        let ballot = poll.ballot(&wallet, choice(name, 2, 2));
        let sent = Ballot::from_bytes(&ballot.to_bytes()).unwrap();
        let nullifier = sent.check(&poll.round, verifying_key()).unwrap();
        assert_eq!(nullifier, ballot.vote.fields.nullifier);
        assert_eq!(sent.vote.fields.question_number, 2);
        assert_eq!(sent.vote.fields.option_index, 2);
    }
}

#[test]
fn a_batch_made_by_the_wallet_counts() {
    let poll = Poll::new();
    let choices = [
        choice("alice", 1, 1),
        choice("alice", 2, 0),
        choice("alice", 3, 3),
        choice("alice2", 1, 0),
        choice("carol", 1, 1),
    ];
    let batch = poll.batch(&alice(), &choices);
    let sent = BallotBatch::from_bytes(&batch.to_bytes()).unwrap();
    let nullifiers = sent.check(&poll.round, verifying_key()).unwrap();
    assert_eq!(nullifiers.len(), 5);
    for (vote, choice) in sent.votes().iter().zip(choices) {
        assert_eq!(vote.fields.question_number, choice.question_number);
        assert_eq!(vote.fields.option_index, choice.option_index);
    }
}

#[test]
fn one_name_has_one_nullifier_per_question() {
    let poll = Poll::new();
    let nullifier = |name, question_number, option_index| {
        let ballot = poll.ballot(&alice(), choice(name, question_number, option_index));
        ballot.vote.fields.nullifier
    };
    assert_eq!(nullifier("alice", 1, 0), nullifier("alice", 1, 1));
    assert_ne!(nullifier("alice", 1, 0), nullifier("alice", 2, 0));
    assert_ne!(nullifier("alice", 1, 0), nullifier("alice2", 1, 0));
}

#[test]
fn every_vote_has_a_fresh_mask() {
    let poll = Poll::new();
    let same_choice = [choice("alice", 1, 1)];
    let first = poll.prove(&alice(), &same_choice).unwrap();
    let second = poll.prove(&alice(), &same_choice).unwrap();
    let together = poll
        .prove(&alice(), &[choice("alice", 1, 1), choice("alice", 2, 1)])
        .unwrap();
    let requests = [
        first.signing_requests(),
        second.signing_requests(),
        together.signing_requests(),
    ]
    .concat();
    let mut randomizers: Vec<pallas::Scalar> =
        requests.iter().map(|request| request.randomizer).collect();
    randomizers.dedup();
    assert_eq!(randomizers.len(), 4);
    for (earlier, randomizer) in randomizers.iter().enumerate() {
        assert!(!randomizers[..earlier].contains(randomizer));
    }

    let keys = [&first, &second].map(|proven| {
        let signature = alice().sign(&proven.signing_requests()[0]);
        let ballot = proven.clone().into_ballot(signature).unwrap();
        ballot.vote.fields.randomized_key
    });
    assert_ne!(keys[0], keys[1]);
}

#[test]
fn every_vote_sent_together_signs_one_message() {
    let poll = Poll::new();
    let proven = poll.prove(
        &alice(),
        &[
            choice("alice", 1, 1),
            choice("alice2", 1, 0),
            choice("alice", 2, 2),
        ],
    );
    let requests = proven.unwrap().signing_requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].message, requests[1].message);
    assert_eq!(requests[0].message, requests[2].message);

    let alone = poll.prove(&alice(), &[choice("alice", 1, 1)]).unwrap();
    assert_ne!(alone.signing_requests()[0].message, requests[0].message);
}

#[test]
fn a_wrong_signature_is_caught_in_the_wallet() {
    let poll = Poll::new();
    let proven = poll
        .prove(&alice(), &[choice("alice", 1, 1), choice("alice", 2, 1)])
        .unwrap();
    let requests = proven.signing_requests();
    let signatures = alice().sign_all(&requests);

    let bobs = bob().sign_all(&requests);
    assert_eq!(
        proven.clone().into_batch(&bobs).unwrap_err(),
        VoteError::InvalidSignature
    );
    let swapped = [signatures[1], signatures[0]];
    assert_eq!(
        proven.clone().into_batch(&swapped).unwrap_err(),
        VoteError::InvalidSignature
    );
    assert_eq!(
        proven.clone().into_batch(&signatures[..1]).unwrap_err(),
        VoteError::WrongNumberOfSignatures
    );
    assert_eq!(
        proven.clone().into_ballot(signatures[0]).unwrap_err(),
        VoteError::NotASingleVote
    );
    proven.into_batch(&signatures).unwrap();
}

#[test]
fn the_wallet_refuses_a_round_made_for_another_list() {
    let poll = Poll::new();
    let mut registrations = example_registrations();
    registrations.push(("mallory", Wallet::new(9).address(0)));
    let another_list = voter_tree(&registrations);
    let refusal = ProvenVotes::prove(
        &alice().viewing_key(),
        &owned_voters(&alice().viewing_key(), &another_list),
        &poll.round,
        &[choice("alice", 1, 1)],
        proving_key(),
        system_rng(),
    );
    assert_eq!(refusal.unwrap_err(), VoteError::ListDoesNotMatchRound);
}

#[test]
fn the_wallet_refuses_what_the_chain_would_refuse() {
    let poll = Poll::new();
    let alice = alice();
    for (choices, refusal) in [
        (vec![], VoteError::NoChoices),
        (vec![choice("bob", 1, 1)], VoteError::NameNotOwned),
        (vec![choice("mallory", 1, 1)], VoteError::NameNotOwned),
        (vec![choice("alice.zec", 1, 1)], VoteError::NameNotOwned),
        (vec![choice("alice", 0, 0)], VoteError::NoSuchQuestion),
        (vec![choice("alice", 4, 0)], VoteError::NoSuchQuestion),
        (vec![choice("alice", 1, 2)], VoteError::NoSuchOption),
        (
            vec![choice("alice", 1, 0), choice("alice", 1, 1)],
            VoteError::RepeatedVote,
        ),
        (
            vec![choice("alice", 1, 0), choice("alice", 2, 9)],
            VoteError::NoSuchOption,
        ),
        (
            vec![choice("alice", 1, 0), choice("bob", 2, 0)],
            VoteError::NameNotOwned,
        ),
        (vec![choice("alice", 1, 0); 51], VoteError::TooManyChoices),
    ] {
        assert_eq!(poll.refusal(&alice, &choices), refusal, "{choices:?}");
    }
}

#[test]
fn a_vote_cannot_be_reused_by_the_chain_for_another_round() {
    let poll = Poll::new();
    let ballot = poll.ballot(&alice(), choice("alice", 1, 1));
    let smaller_list = voter_tree(&example_registrations()[..3]);
    let another_round = example_round(&smaller_list);
    assert_eq!(
        ballot.check(&another_round, verifying_key()),
        Err(BallotError::WrongRound)
    );
}

#[test]
fn keys_and_masks_are_not_printed() {
    let poll = Poll::new();
    let proven = poll.prove(&alice(), &[choice("alice", 1, 1)]).unwrap();
    assert_eq!(format!("{proven:?}"), "ProvenVotes(1 votes, hidden)");
    assert_eq!(
        format!("{:?}", proven.signing_requests()[0]),
        "SigningRequest(hidden)"
    );
}

#[test]
fn fifty_votes_can_be_sent_together() {
    use zns_voting::poll::{Question, RoundSetup, VoteOption};
    let voter_tree = example_voter_tree();
    let options = || {
        ["Yes", "No"]
            .map(|label| VoteOption::new(label, "").unwrap())
            .to_vec()
    };
    let questions = (0..50).map(|_| Question::new("A question", "", "", options()).unwrap());
    let setup = RoundSetup {
        voter_list_root: voter_tree.root(),
        ..example_round(&voter_tree).setup().clone()
    };
    let round = Round::new(setup, questions.collect()).unwrap();
    let choices: Vec<_> = (1..=50)
        .map(|question_number| choice("bob", question_number, 1))
        .collect();
    let owned = owned_voters(&bob().viewing_key(), &voter_tree);
    let proven = ProvenVotes::prove(
        &bob().viewing_key(),
        &owned,
        &round,
        &choices,
        proving_key(),
        system_rng(),
    );
    let proven = proven.unwrap();
    let signatures = bob().sign_all(&proven.signing_requests());
    let batch = proven.into_batch(&signatures).unwrap();
    assert_eq!(batch.check(&round, verifying_key()).unwrap().len(), 50);
}
