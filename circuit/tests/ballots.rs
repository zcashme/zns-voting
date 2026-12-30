mod support;

use support::{ballots::*, fixtures::*, rounds::*};
use zns_voting_circuit::backend::pasta_curves::{
    group::ff::{Field, PrimeField},
    pallas,
};
use zns_voting_circuit::{
    ballot::{ballot_size, message_to_sign, Ballot, BallotError, Vote, VOTE_SIZE},
    elgamal::Ciphertext,
    name_vote::{NameVoteProof, RandomizedKey, PROOF_SIZE},
    poll::{Round, MAX_OPTIONS, MAX_QUESTIONS},
};

/// An answer to each of the example round's three questions.
const ANSWERS: [Option<u32>; 3] = [Some(1), Some(2), Some(3)];

struct Poll {
    voter_list: VoterList,
    round: Round,
}

impl Poll {
    fn new() -> Self {
        let voter_list = VoterList::example();
        let round = example_round(voter_list.root());
        Self { voter_list, round }
    }

    fn alices_votes(&self, answers: &[Option<u32>]) -> UnsignedBallot {
        prove_ballot(&self.voter_list, &alice(), 0, &self.round, answers)
    }

    fn alices_ballot(&self) -> Ballot {
        self.alices_votes(&ANSWERS).ballot(&self.round)
    }

    fn check(&self, ballot: &Ballot) -> Result<Vec<pallas::Base>, BallotError> {
        ballot.check(&self.round, &ea_pk(), verifying_key())
    }

    fn later_round(&self) -> Round {
        let mut setup = example_setup(self.voter_list.root());
        setup.creation_height += 1;
        Round::new(setup, example_questions()).unwrap()
    }
}

fn resigned(mut ballot: Ballot, owner: &UnsignedBallot) -> Ballot {
    let message = message_to_sign(ballot.round_id, &ballot.randomized_key, &ballot.votes);
    ballot.signature = sign(&owner.signing_key, &message);
    ballot
}

/// A ballot with real keys and ciphertexts and made-up proofs.
fn some_ballot() -> Ballot {
    let witness = VoterList::example().witness(&alice(), 0);
    let statements = [1u64, 2, 3].map(|poll| witness.statement(pallas::Base::from(poll)).unwrap());
    Ballot {
        round_id: pallas::Base::from(7),
        randomized_key: statements[0].randomized_key.clone(),
        votes: statements
            .iter()
            .map(|statement| Vote {
                ciphertexts: statement.ciphertexts,
                nullifier: statement.nullifier,
                proof: NameVoteProof::try_from([3; PROOF_SIZE].as_slice()).unwrap(),
            })
            .collect(),
        signature: [4; 64],
    }
}

const ROUND_ID_AT: usize = 0;
const RANDOMIZED_KEY_AT: usize = 32;
const VOTES_AT: usize = 64;
/// Inside a vote.
const NULLIFIER_AT: usize = MAX_OPTIONS * 64;
const PROOF_AT: usize = NULLIFIER_AT + 32;

#[test]
fn a_ballot_survives_being_written_and_read() {
    let ballot = some_ballot();
    let bytes = ballot.to_bytes();
    assert_eq!(VOTE_SIZE, 5_152);
    assert_eq!(bytes.len(), 15_584);
    assert_eq!(bytes.len(), ballot_size(3));
    assert_eq!(Ballot::from_bytes(&bytes).unwrap(), ballot);
    assert_eq!(
        bytes[RANDOMIZED_KEY_AT..][..32],
        ballot.randomized_key.to_bytes()
    );
    for (number, vote) in ballot.votes.iter().enumerate() {
        let vote_bytes = &bytes[VOTES_AT + number * VOTE_SIZE..][..VOTE_SIZE];
        for (index, ciphertext) in vote.ciphertexts.iter().enumerate() {
            assert_eq!(vote_bytes[64 * index..][..64], ciphertext.to_bytes());
        }
        assert_eq!(vote_bytes[NULLIFIER_AT..][..32], vote.nullifier.to_repr());
        assert_eq!(vote_bytes[PROOF_AT..], [3; PROOF_SIZE]);
    }
    assert_eq!(bytes[bytes.len() - 64..], [4; 64]);
}

#[test]
fn a_ballot_of_any_other_length_is_refused() {
    let bytes = some_ballot().to_bytes();
    let size = bytes.len();
    for length in [0, 1, 31, 32, size - 1, size - VOTE_SIZE - 1] {
        assert_eq!(
            Ballot::from_bytes(&bytes[..length]).unwrap_err(),
            BallotError::WrongLength,
            "{length} bytes"
        );
    }
    let longer = [bytes.as_slice(), &[0]].concat();
    assert_eq!(
        Ballot::from_bytes(&longer).unwrap_err(),
        BallotError::WrongLength
    );
}

#[test]
fn a_ballot_has_one_to_fifty_votes() {
    let mut ballot = some_ballot();
    let vote = ballot.votes[0].clone();
    for (vote_count, is_read) in [(0, false), (1, true), (MAX_QUESTIONS, true), (51, false)] {
        ballot.votes = vec![vote.clone(); vote_count];
        let bytes = ballot.to_bytes();
        assert_eq!(bytes.len(), ballot_size(vote_count));
        assert_eq!(Ballot::from_bytes(&bytes).is_ok(), is_read, "{vote_count}");
    }
}

#[test]
fn a_number_written_in_a_second_way_is_refused() {
    let second_nullifier_at = VOTES_AT + VOTE_SIZE + NULLIFIER_AT;
    for field_element_at in [ROUND_ID_AT, VOTES_AT + NULLIFIER_AT, second_nullifier_at] {
        let mut bytes = some_ballot().to_bytes();
        bytes[field_element_at..][..32].fill(0xff);
        assert_eq!(
            Ballot::from_bytes(&bytes).unwrap_err(),
            BallotError::NonCanonicalFieldElement
        );
    }
}

fn points_that_are_no_points() -> [[u8; 32]; 2] {
    let identity = [0; 32];
    let not_on_the_curve = {
        let mut bytes = [0xff; 32];
        bytes[31] = 0x7f;
        bytes
    };
    [identity, not_on_the_curve]
}

#[test]
fn a_key_that_is_no_key_is_refused() {
    for key in points_that_are_no_points() {
        assert!(RandomizedKey::from_bytes(key).is_err());
        let mut bytes = some_ballot().to_bytes();
        bytes[RANDOMIZED_KEY_AT..][..32].copy_from_slice(&key);
        assert_eq!(
            Ballot::from_bytes(&bytes).unwrap_err(),
            BallotError::InvalidRandomizedKey
        );
    }
}

#[test]
fn a_ciphertext_that_is_not_two_points_is_refused() {
    for point in points_that_are_no_points() {
        let mut ciphertext = some_ballot().votes[0].ciphertexts[0].to_bytes();
        ciphertext[32..].copy_from_slice(&point);
        assert!(Ciphertext::from_bytes(&ciphertext).is_err());
        for vote_number in [0, 2] {
            for point_number in 0..2 * MAX_OPTIONS {
                let mut bytes = some_ballot().to_bytes();
                let at = VOTES_AT + vote_number * VOTE_SIZE + 32 * point_number;
                bytes[at..][..32].copy_from_slice(&point);
                assert_eq!(
                    Ballot::from_bytes(&bytes).unwrap_err(),
                    BallotError::InvalidCiphertext
                );
            }
        }
    }
}

#[test]
fn no_bytes_crash_the_reader() {
    let valid = some_ballot().to_bytes();
    let mut random_byte = {
        let mut state = pallas::Base::random(&mut system_rng()).to_repr();
        move || {
            state = blake2b_simd::blake2b(&state).as_bytes()[..32]
                .try_into()
                .unwrap();
            state[0]
        }
    };
    for _ in 0..2_000 {
        let mut bytes = valid.clone();
        match random_byte() % 3 {
            0 => bytes.truncate(usize::from(random_byte()) * 67 % valid.len()),
            1 => bytes
                .iter_mut()
                .take(200)
                .for_each(|byte| *byte = random_byte()),
            _ => {
                let at = (usize::from(random_byte()) << 8 | usize::from(random_byte()))
                    % (VOTES_AT + PROOF_AT);
                bytes[at] ^= 1 << (random_byte() % 8);
            }
        }
        if let Ok(ballot) = Ballot::from_bytes(&bytes) {
            assert_eq!(ballot.to_bytes(), bytes);
            let round = example_round(pallas::Base::from(77));
            let _ = ballot.check(&round, &ea_pk(), verifying_key());
        }
    }
}

#[test]
fn everything_but_the_proofs_is_signed() {
    let ballot = some_ballot();
    let other = {
        let witness = VoterList::example().witness(&bob(), 2);
        witness.statement(poll_id("poll")).unwrap()
    };
    let message =
        |ballot: &Ballot| message_to_sign(ballot.round_id, &ballot.randomized_key, &ballot.votes);
    assert_eq!(message(&ballot), message(&ballot.clone()));

    let mut another_proof = ballot.clone();
    another_proof.votes[1].proof = NameVoteProof::try_from([5; PROOF_SIZE].as_slice()).unwrap();
    assert_eq!(message(&ballot), message(&another_proof));

    type Statement = zns_voting_circuit::name_vote::NameVoteStatement;
    let changes: [fn(&mut Ballot, &Statement); 10] = [
        |ballot, _| ballot.round_id += pallas::Base::one(),
        |ballot, other| ballot.randomized_key = other.randomized_key.clone(),
        |ballot, _| {
            ballot.votes.pop();
        },
        |ballot, _| {
            ballot.votes.remove(0);
        },
        |ballot, _| ballot.votes.push(ballot.votes[0].clone()),
        |ballot, _| ballot.votes.swap(0, 1),
        |ballot, other| ballot.votes[0].nullifier = other.nullifier,
        |ballot, other| ballot.votes[2].ciphertexts = other.ciphertexts,
        |ballot, other| ballot.votes[1].ciphertexts[MAX_OPTIONS - 1] = other.ciphertexts[0],
        |ballot, _| ballot.votes[1].ciphertexts.swap(0, 1),
    ];
    let mut messages = vec![message(&ballot)];
    for change in changes {
        let mut changed = ballot.clone();
        change(&mut changed, &other);
        messages.push(message(&changed));
    }
    messages.sort_unstable();
    messages.dedup();
    assert_eq!(messages.len(), 11);
}

#[test]
fn an_honest_ballot_counts_and_gives_a_nullifier_for_each_question() {
    let poll = Poll::new();
    let skips = [[Some(0), None, Some(3)], [None, None, Some(0)], [None; 3]];
    for answers in [ANSWERS].into_iter().chain(skips) {
        let votes = poll.alices_votes(&answers);
        let ballot = votes.ballot(&poll.round);
        let sent = Ballot::from_bytes(&ballot.to_bytes()).unwrap();
        let mut nullifiers = poll.check(&sent).unwrap();
        let expected: Vec<_> = votes.votes.iter().map(|vote| vote.nullifier).collect();
        assert_eq!(nullifiers, expected);
        for (vote, answer) in sent.votes.iter().zip(answers) {
            assert_eq!(decrypt(&vote.ciphertexts), bits_of(answer));
        }
        nullifiers.sort_unstable_by_key(|nullifier| nullifier.to_repr());
        nullifiers.dedup();
        assert_eq!(nullifiers.len(), 3);
    }
}

#[test]
fn an_entry_has_the_same_nullifiers_whatever_it_answers() {
    let poll = Poll::new();
    let nullifiers = |answers| {
        let ballot = poll.alices_votes(answers).ballot(&poll.round);
        poll.check(&ballot).unwrap()
    };
    assert_eq!(nullifiers(&ANSWERS), nullifiers(&[Some(0), None, Some(1)]));
}

#[test]
fn every_entry_has_nullifiers_of_its_own() {
    let poll = Poll::new();
    let mut nullifiers = Vec::new();
    for (voter, position) in [(alice(), 0), (alice(), 1), (bob(), 2)] {
        let votes = prove_ballot(&poll.voter_list, &voter, position, &poll.round, &ANSWERS);
        nullifiers.extend(poll.check(&votes.ballot(&poll.round)).unwrap());
    }
    nullifiers.sort_unstable_by_key(|nullifier| nullifier.to_repr());
    nullifiers.dedup();
    assert_eq!(nullifiers.len(), 9);
}

#[test]
fn a_ballot_without_a_vote_for_every_question_is_refused() {
    let poll = Poll::new();
    let votes = poll.alices_votes(&ANSWERS);

    let mut one_missing = votes.ballot(&poll.round);
    one_missing.votes.pop();
    assert_eq!(
        poll.check(&resigned(one_missing, &votes)),
        Err(BallotError::WrongVoteCount)
    );

    let mut first_missing = votes.ballot(&poll.round);
    first_missing.votes.remove(0);
    assert_eq!(
        poll.check(&resigned(first_missing, &votes)),
        Err(BallotError::WrongVoteCount)
    );

    let mut one_twice = votes.ballot(&poll.round);
    one_twice.votes.push(one_twice.votes[2].clone());
    assert_eq!(
        poll.check(&resigned(one_twice, &votes)),
        Err(BallotError::WrongVoteCount)
    );

    let only_two = poll.alices_votes(&ANSWERS[..2]);
    assert_eq!(
        poll.check(&only_two.ballot(&poll.round)),
        Err(BallotError::WrongVoteCount)
    );
}

#[test]
fn votes_in_another_order_are_refused() {
    let poll = Poll::new();
    let votes = poll.alices_votes(&ANSWERS);
    let mut ballot = votes.ballot(&poll.round);
    ballot.votes.swap(0, 1);
    assert_eq!(poll.check(&ballot), Err(BallotError::InvalidSignature));
    assert_eq!(
        poll.check(&resigned(ballot, &votes)),
        Err(BallotError::InvalidProof)
    );

    let mut one_vote_twice = votes.ballot(&poll.round);
    one_vote_twice.votes[1] = one_vote_twice.votes[0].clone();
    assert_eq!(
        poll.check(&resigned(one_vote_twice, &votes)),
        Err(BallotError::InvalidProof)
    );
}

/// Every vote is proven with the ballot's one key. A vote proven with another key does not fit,
/// even one the same entry made for the same question.
#[test]
fn a_vote_from_another_ballot_is_refused() {
    let poll = Poll::new();
    let votes = poll.alices_votes(&ANSWERS);
    let alices_other_ballot = poll.alices_votes(&ANSWERS);
    let bobs_ballot = prove_ballot(&poll.voter_list, &bob(), 2, &poll.round, &ANSWERS);
    for another in [&alices_other_ballot, &bobs_ballot] {
        for question in 0..3 {
            let mut ballot = votes.ballot(&poll.round);
            ballot.votes[question] = another.votes[question].clone();
            assert_eq!(
                poll.check(&resigned(ballot, &votes)),
                Err(BallotError::InvalidProof)
            );
        }
    }
}

#[test]
fn an_answer_changed_after_signing_is_refused() {
    let poll = Poll::new();
    let another_answer = poll.alices_votes(&ANSWERS).votes[0].ciphertexts;
    let mut ballot = poll.alices_ballot();
    ballot.votes[0].ciphertexts = another_answer;
    assert_eq!(poll.check(&ballot), Err(BallotError::InvalidSignature));

    let mut ballot = poll.alices_ballot();
    ballot.votes[2].ciphertexts.swap(0, 1);
    assert_eq!(poll.check(&ballot), Err(BallotError::InvalidSignature));
}

#[test]
fn the_owner_cannot_change_the_answer_of_a_proof() {
    let poll = Poll::new();
    let votes = poll.alices_votes(&ANSWERS);
    let another_answer = poll.alices_votes(&[Some(0), Some(0), Some(0)]).votes[1].ciphertexts;

    let mut ballot = votes.ballot(&poll.round);
    ballot.votes[1].ciphertexts = another_answer;
    assert_eq!(
        poll.check(&resigned(ballot, &votes)),
        Err(BallotError::InvalidProof)
    );

    let mut ballot = votes.ballot(&poll.round);
    ballot.votes[1].ciphertexts.swap(0, 1);
    assert_eq!(
        poll.check(&resigned(ballot, &votes)),
        Err(BallotError::InvalidProof)
    );
}

#[test]
fn a_ballot_encrypted_to_another_rounds_key_is_refused() {
    let poll = Poll::new();
    let ballot = poll.alices_ballot();
    let mut another_key = ea_pk().to_bytes();
    another_key[31] ^= 0x80;
    let another_key = zns_voting_circuit::elgamal::EaPk::from_bytes(another_key).unwrap();
    assert_eq!(
        ballot.check(&poll.round, &another_key, verifying_key()),
        Err(BallotError::InvalidProof)
    );
}

#[test]
fn a_ballot_moved_to_another_round_is_refused() {
    let poll = Poll::new();
    let later_round = poll.later_round();
    let votes = poll.alices_votes(&ANSWERS);
    let ballot = votes.ballot(&poll.round);
    assert!(poll.check(&ballot).is_ok());
    assert_eq!(
        ballot.check(&later_round, &ea_pk(), verifying_key()),
        Err(BallotError::WrongRound)
    );

    let mut renamed = ballot.clone();
    renamed.round_id = later_round.id();
    assert_eq!(
        renamed.check(&later_round, &ea_pk(), verifying_key()),
        Err(BallotError::InvalidSignature)
    );
    assert_eq!(
        resigned(renamed, &votes).check(&later_round, &ea_pk(), verifying_key()),
        Err(BallotError::InvalidProof)
    );
}

#[test]
fn someone_elses_signature_is_refused() {
    let poll = Poll::new();
    let bobs_votes = prove_ballot(&poll.voter_list, &bob(), 2, &poll.round, &ANSWERS);
    let ballot = poll.alices_ballot();
    assert_eq!(
        poll.check(&resigned(ballot.clone(), &bobs_votes)),
        Err(BallotError::InvalidSignature)
    );

    let mut with_bobs_key = ballot;
    with_bobs_key.randomized_key = bobs_votes.randomized_key.clone();
    assert_eq!(
        poll.check(&resigned(with_bobs_key, &bobs_votes)),
        Err(BallotError::InvalidProof)
    );
}

#[test]
fn a_viewing_key_is_not_enough_to_vote() {
    let poll = Poll::new();
    let alices_votes = poll.alices_votes(&ANSWERS);
    let thief = Person::new(9);
    let thiefs_key = thief
        .signing_key
        .randomize(&spend_auth_randomizer(&random_scalar()));
    let signed_by_the_thief = |mut ballot: Ballot| {
        let message = message_to_sign(ballot.round_id, &ballot.randomized_key, &ballot.votes);
        ballot.signature = sign(&thiefs_key, &message);
        ballot
    };

    let ballot = signed_by_the_thief(alices_votes.ballot(&poll.round));
    assert_eq!(poll.check(&ballot), Err(BallotError::InvalidSignature));

    let thiefs_public_key =
        zns_voting_circuit::backend::orchard::primitives::redpallas::VerificationKey::from(
            &thiefs_key,
        );
    let mut ballot = ballot;
    ballot.randomized_key = RandomizedKey::try_from(thiefs_public_key).unwrap();
    assert_eq!(
        poll.check(&signed_by_the_thief(ballot)),
        Err(BallotError::InvalidProof)
    );
}

#[test]
fn a_proof_for_another_voter_list_is_refused() {
    let poll = Poll::new();
    let mallorys_list = VoterList::new(&[bob().address(0)]);
    let votes = prove_ballot(&mallorys_list, &bob(), 0, &poll.round, &ANSWERS);
    assert_eq!(
        poll.check(&votes.ballot(&poll.round)),
        Err(BallotError::InvalidProof)
    );
}

#[test]
fn a_changed_nullifier_or_proof_is_refused() {
    let poll = Poll::new();
    let votes = poll.alices_votes(&ANSWERS);
    let ballot = votes.ballot(&poll.round);

    for question in 0..3 {
        let mut another_nullifier = ballot.clone();
        another_nullifier.votes[question].nullifier += pallas::Base::one();
        assert_eq!(
            poll.check(&resigned(another_nullifier, &votes)),
            Err(BallotError::InvalidProof)
        );

        let mut bytes = ballot.to_bytes();
        bytes[VOTES_AT + (question + 1) * VOTE_SIZE - 1] ^= 1;
        let changed_proof = Ballot::from_bytes(&bytes).unwrap();
        assert_eq!(poll.check(&changed_proof), Err(BallotError::InvalidProof));
    }
}
