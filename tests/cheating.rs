mod support;

use std::sync::Arc;

use ed25519_dalek::SigningKey;
use support::*;
use zns_voting::{
    backend::pasta_curves::{group::ff::Field, pallas},
    ballot::{message_to_sign, Ballot, Vote},
    elgamal::EaPk,
    poll::Round,
    vote::SigningRequest,
    voter_list::VoterTree,
    voting_server::{Refusal, Submission, VotingServer},
    RoundBinding, RoundExecutor, VotingDb, VotingError,
};
use zns_voting_circuit::name_vote::{HiddenVote, NameVoteWitness};

struct Made {
    ballot: Ballot,
    randomizer: pallas::Scalar,
}

fn make(wallet: &Wallet, round: &Round, ea_pk: EaPk, tree: &VoterTree, entry: u32) -> Made {
    let randomizer = pallas::Scalar::random(&mut rng());
    let proven = (1..=3).map(|question| {
        let vote = HiddenVote::new(ea_pk, Some(question % 2), rng()).unwrap();
        let path = tree.path(entry).unwrap();
        let witness = NameVoteWitness::new(
            wallet.viewing_key(),
            wallet.address(),
            path,
            randomizer,
            vote,
        );
        let poll_id = round.poll_id(question).unwrap();
        proving_key()
            .prove(&witness.unwrap(), poll_id, rng())
            .unwrap()
    });
    let proven: Vec<_> = proven.collect();
    let randomized_key = proven[0].0.randomized_key.clone();
    let votes = proven.into_iter().map(|(statement, proof)| Vote {
        ciphertexts: statement.ciphertexts,
        nullifier: statement.nullifier,
        proof,
    });
    let ballot = Ballot {
        round_id: round.id(),
        randomized_key,
        votes: votes.collect(),
        signature: [0; 64],
    };
    let ballot = signed(ballot, wallet, randomizer);
    Made { ballot, randomizer }
}

fn signed(mut ballot: Ballot, wallet: &Wallet, randomizer: pallas::Scalar) -> Ballot {
    let message = message_to_sign(ballot.round_id, &ballot.randomized_key, &ballot.votes);
    ballot.signature = wallet.sign(&SigningRequest {
        message,
        randomizer,
    });
    ballot
}

impl Election {
    fn alices(&self) -> Made {
        make(&alice(), &self.round, self.server.ea_pk(), &self.tree, 0)
    }

    fn submit(&self, ballot: &Ballot) -> Submission {
        block_on(self.server.submit_ballot(&ballot.to_bytes())).unwrap()
    }

    #[track_caller]
    fn refuses(&self, ballot: &Ballot) {
        assert_eq!(self.submit(ballot), Submission::Refused(Refusal::Invalid));
        assert_eq!(self.server.totals(), [vec![0; 2], vec![0; 3], vec![0; 4]]);
    }

    #[track_caller]
    fn counts(&self, ballot: &Ballot) {
        assert_eq!(self.submit(ballot), Submission::Counted);
        assert_eq!(
            self.server.totals(),
            [vec![0, 1], vec![1, 0, 0], vec![0, 1, 0, 0]]
        );
    }
}

#[test]
fn someone_without_a_name_cannot_vote() {
    let election = Election::new();
    let key = election.server.ea_pk();
    let own_list = voter_tree(&[mallory().address()]);
    election.refuses(&make(&mallory(), &election.round, key, &own_list, 0).ballot);
    election.refuses(&make(&mallory(), &election.round, key, &election.tree, 0).ballot);
    election.counts(&election.alices().ballot);
}

#[test]
fn a_viewing_key_is_not_enough_to_vote() {
    let election = Election::new();
    let Made { ballot, randomizer } = election.alices();
    election.refuses(&signed(ballot.clone(), &mallory(), randomizer));

    let own_list = voter_tree(&[mallory().address()]);
    let key = election.server.ea_pk();
    let mallorys = make(&mallory(), &election.round, key, &own_list, 0);
    let mut with_mallorys_key = ballot.clone();
    with_mallorys_key.randomized_key = mallorys.ballot.randomized_key;
    election.refuses(&signed(with_mallorys_key, &mallory(), mallorys.randomizer));
    election.counts(&ballot);
}

#[test]
fn a_vote_cannot_change_after_it_is_proven() {
    let election = Election::new();
    let Made { ballot, randomizer } = election.alices();
    let changes: [fn(&mut Vote); 2] = [
        |vote| vote.ciphertexts.swap(0, 1),
        |vote| vote.nullifier += pallas::Base::ONE,
    ];
    for change in changes {
        let mut changed = ballot.clone();
        change(&mut changed.votes[0]);
        election.refuses(&changed);
        election.refuses(&signed(changed, &alice(), randomizer));
    }
    election.counts(&ballot);
}

#[test]
fn a_ballot_fits_one_round_and_has_one_vote_for_each_question() {
    let election = Election::new();
    let later = Election::created_at(1_201);
    let key = later.server.ea_pk();

    let Made {
        mut ballot,
        randomizer,
    } = make(&alice(), &election.round, key, &election.tree, 0);
    ballot.round_id = later.round.id();
    later.refuses(&ballot);
    later.refuses(&signed(ballot, &alice(), randomizer));

    let other_key = make(
        &alice(),
        &later.round,
        election.server.ea_pk(),
        &later.tree,
        0,
    );
    later.refuses(&other_key.ballot);

    let Made { ballot, randomizer } = later.alices();
    let changes: [fn(&mut Vec<Vote>); 4] = [
        |votes| votes.swap(0, 1),
        |votes| votes[1] = votes[0].clone(),
        |votes| votes.push(votes[0].clone()),
        |votes| votes.truncate(2),
    ];
    for change in changes {
        let mut changed = ballot.clone();
        change(&mut changed.votes);
        later.refuses(&signed(changed, &alice(), randomizer));
    }
    later.counts(&ballot);
}

#[test]
fn a_wallet_refuses_a_round_its_organiser_did_not_sign() {
    let election = Election::new();
    let open = |binding: RoundBinding| {
        let database = Arc::new(VotingDb::open_in_memory().unwrap());
        RoundExecutor::new(database, election.server.clone(), binding, proving_key())
    };
    let signed = election.binding(&alice());

    let another_key = Election::new().server.ea_pk();
    let mut setup = election.round.setup().clone();
    setup.voter_list_root = voter_tree(&[alice().address(), mallory().address()]).root();
    let another_list = Round::new(setup, election.round.questions().to_vec()).unwrap();
    let stranger = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();

    let changes: [&dyn Fn(&mut RoundBinding); 4] = [
        &|binding| binding.ea_pk = another_key,
        &|binding| binding.round = another_list.clone(),
        &|binding| binding.trusted_keys = vec![stranger],
        &|binding| binding.trusted_keys = vec![],
    ];
    for change in changes {
        let mut changed = signed.clone();
        change(&mut changed);
        assert!(matches!(open(changed), Err(VotingError::RoundNotSigned)));
    }

    let mut with_two_keys = signed;
    with_two_keys.trusted_keys.insert(0, stranger);
    open(with_two_keys).unwrap();
}
