mod support;

use support::{ballots::*, fixtures::*, rounds::*};
use zns_voting_circuit::backend::pasta_curves::{
    group::ff::{Field, PrimeField},
    pallas,
};
use zns_voting_circuit::{
    ballot::{message_to_sign, Ballot, BallotError, VoteFields, BALLOT_SIZE},
    elgamal::Ciphertext,
    name_vote::{NameVoteProof, RandomizedKey, PROOF_SIZE},
    poll::{Round, MAX_OPTIONS},
};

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

    fn alices_vote(&self, question_number: u32, option_index: u32) -> UnsignedVote {
        prove_vote(
            &self.voter_list,
            &alice(),
            0,
            &self.round,
            question_number,
            option_index,
        )
    }

    fn alices_ballot(&self) -> Ballot {
        self.alices_vote(1, 1).ballot(&self.round)
    }

    fn check(&self, ballot: &Ballot) -> Result<pallas::Base, BallotError> {
        ballot.check(&self.round, &ea_pk(), verifying_key())
    }

    fn later_round(&self) -> Round {
        let mut setup = example_setup(self.voter_list.root());
        setup.creation_height += 1;
        Round::new(setup, example_questions()).unwrap()
    }
}

fn resigned(mut ballot: Ballot, vote: &UnsignedVote) -> Ballot {
    let message = message_to_sign(ballot.round_id, &ballot.fields);
    ballot.signature = sign(&vote.signing_key, &message);
    ballot
}

fn some_fields() -> VoteFields {
    let witness = VoterList::example().witness(&alice(), 0);
    let statement = witness.statement(poll_id("poll")).unwrap();
    VoteFields {
        question_number: 1,
        ciphertexts: statement.ciphertexts,
        nullifier: statement.nullifier,
        randomized_key: statement.randomized_key,
    }
}

fn some_ballot() -> Ballot {
    Ballot {
        round_id: pallas::Base::from(7),
        fields: some_fields(),
        proof: NameVoteProof::try_from([3; PROOF_SIZE].as_slice()).unwrap(),
        signature: [4; 64],
    }
}

const ROUND_ID_AT: usize = 0;
const QUESTION_NUMBER_AT: usize = 32;
const CIPHERTEXTS_AT: usize = 36;
const NULLIFIER_AT: usize = 548;
const RANDOMIZED_KEY_AT: usize = 580;
const PROOF_AT: usize = 612;

#[test]
fn a_ballot_survives_being_written_and_read() {
    let ballot = some_ballot();
    let bytes = ballot.to_bytes();
    assert_eq!(bytes.len(), 5284);
    assert_eq!(Ballot::from_bytes(&bytes).unwrap(), ballot);
    assert_eq!(bytes[QUESTION_NUMBER_AT..][..4], [1, 0, 0, 0]);
    for (index, ciphertext) in ballot.fields.ciphertexts.iter().enumerate() {
        assert_eq!(
            bytes[CIPHERTEXTS_AT + 64 * index..][..64],
            ciphertext.to_bytes()
        );
    }
    assert_eq!(bytes[PROOF_AT..][..PROOF_SIZE], [3; PROOF_SIZE]);
    assert_eq!(bytes[BALLOT_SIZE - 64..], [4; 64]);
}

#[test]
fn a_ballot_of_any_other_length_is_refused() {
    let bytes = some_ballot().to_bytes().to_vec();
    for length in [0, 1, 31, 32, BALLOT_SIZE - 1] {
        assert_eq!(
            Ballot::from_bytes(&bytes[..length]).unwrap_err(),
            BallotError::WrongLength
        );
    }
    let longer = [bytes.as_slice(), &[0]].concat();
    assert_eq!(
        Ballot::from_bytes(&longer).unwrap_err(),
        BallotError::WrongLength
    );
}

#[test]
fn a_number_written_in_a_second_way_is_refused() {
    for field_element_at in [ROUND_ID_AT, NULLIFIER_AT] {
        let mut bytes = some_ballot().to_bytes();
        bytes[field_element_at..][..32].fill(0xff);
        assert_eq!(
            Ballot::from_bytes(&bytes).unwrap_err(),
            BallotError::NonCanonicalFieldElement
        );
    }
}

#[test]
fn a_key_that_is_no_key_is_refused() {
    let identity = [0; 32];
    let not_on_the_curve = {
        let mut bytes = [0xff; 32];
        bytes[31] = 0x7f;
        bytes
    };
    for key in [identity, not_on_the_curve] {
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
    let identity = [0; 32];
    let not_on_the_curve = {
        let mut bytes = [0xff; 32];
        bytes[31] = 0x7f;
        bytes
    };
    for point in [identity, not_on_the_curve] {
        let mut ciphertext = some_fields().ciphertexts[0].to_bytes();
        ciphertext[32..].copy_from_slice(&point);
        assert!(Ciphertext::from_bytes(&ciphertext).is_err());
        for point_number in 0..2 * MAX_OPTIONS {
            let mut bytes = some_ballot().to_bytes();
            bytes[CIPHERTEXTS_AT + 32 * point_number..][..32].copy_from_slice(&point);
            assert_eq!(
                Ballot::from_bytes(&bytes).unwrap_err(),
                BallotError::InvalidCiphertext
            );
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
        let mut bytes = valid.to_vec();
        match random_byte() % 3 {
            0 => bytes.truncate(usize::from(random_byte()) * 19 % BALLOT_SIZE),
            1 => bytes
                .iter_mut()
                .take(200)
                .for_each(|byte| *byte = random_byte()),
            _ => {
                let at = (usize::from(random_byte()) << 8 | usize::from(random_byte())) % PROOF_AT;
                bytes[at] ^= 1 << (random_byte() % 8);
            }
        }
        if let Ok(ballot) = Ballot::from_bytes(&bytes) {
            assert_eq!(ballot.to_bytes().as_slice(), bytes);
            let round = example_round(pallas::Base::from(77));
            let _ = ballot.check(&round, &ea_pk(), verifying_key());
        }
    }
}

#[test]
fn everything_but_the_proof_is_signed() {
    let fields = some_fields();
    let round_id = pallas::Base::from(7);
    let message = message_to_sign(round_id, &fields);
    assert_eq!(message, message_to_sign(round_id, &fields));

    let other = {
        let witness = VoterList::example().witness(&bob(), 2);
        witness.statement(poll_id("poll")).unwrap()
    };
    let changes: [fn(&mut VoteFields, &zns_voting_circuit::name_vote::NameVoteStatement); 6] = [
        |fields, _| fields.question_number += 1,
        |fields, other| fields.ciphertexts = other.ciphertexts,
        |fields, other| fields.ciphertexts[MAX_OPTIONS - 1] = other.ciphertexts[0],
        |fields, _| fields.ciphertexts.swap(0, 1),
        |fields, other| fields.nullifier = other.nullifier,
        |fields, other| fields.randomized_key = other.randomized_key.clone(),
    ];
    let mut messages = vec![message, message_to_sign(pallas::Base::from(8), &fields)];
    for change in changes {
        let mut changed = fields.clone();
        change(&mut changed, &other);
        messages.push(message_to_sign(round_id, &changed));
    }
    messages.sort_unstable();
    messages.dedup();
    assert_eq!(messages.len(), 8);
}

#[test]
fn an_honest_ballot_counts_and_gives_its_nullifier() {
    let poll = Poll::new();
    for (question_number, option_index) in [(1, 0), (1, 1), (2, 2), (3, 3)] {
        let vote = poll.alices_vote(question_number, option_index);
        let nullifier = vote.fields.nullifier;
        let ballot = vote.ballot(&poll.round);
        let sent = Ballot::from_bytes(&ballot.to_bytes()).unwrap();
        assert_eq!(poll.check(&sent), Ok(nullifier));
    }
}

#[test]
fn one_name_has_one_nullifier_per_question_whatever_it_answers() {
    let poll = Poll::new();
    let nullifier = |question_number, option_index| {
        let ballot = poll
            .alices_vote(question_number, option_index)
            .ballot(&poll.round);
        poll.check(&ballot).unwrap()
    };
    assert_eq!(nullifier(1, 0), nullifier(1, 1));
    assert_ne!(nullifier(1, 0), nullifier(2, 0));
}

#[test]
fn every_entry_can_answer_the_same_question() {
    let poll = Poll::new();
    let nullifiers = [(alice(), 0), (alice(), 1), (bob(), 2)].map(|(voter, position)| {
        let vote = prove_vote(&poll.voter_list, &voter, position, &poll.round, 1, 1);
        poll.check(&vote.ballot(&poll.round)).unwrap()
    });
    assert_ne!(nullifiers[0], nullifiers[1]);
    assert_ne!(nullifiers[0], nullifiers[2]);
    assert_ne!(nullifiers[1], nullifiers[2]);
}

#[test]
fn an_answer_changed_after_signing_is_refused() {
    let poll = Poll::new();
    let another_answer = poll.alices_vote(1, 0).fields.ciphertexts;
    let mut ballot = poll.alices_ballot();
    ballot.fields.ciphertexts = another_answer;
    assert_eq!(poll.check(&ballot), Err(BallotError::InvalidSignature));

    let mut ballot = poll.alices_ballot();
    ballot.fields.ciphertexts.swap(0, 1);
    assert_eq!(poll.check(&ballot), Err(BallotError::InvalidSignature));
}

#[test]
fn the_owner_cannot_change_the_answer_of_a_proof() {
    let poll = Poll::new();
    let vote = poll.alices_vote(1, 1);
    let another_answer = poll.alices_vote(1, 0).fields.ciphertexts;

    let mut ballot = vote.ballot(&poll.round);
    ballot.fields.ciphertexts = another_answer;
    assert_eq!(
        poll.check(&resigned(ballot, &vote)),
        Err(BallotError::InvalidProof)
    );

    let mut ballot = vote.ballot(&poll.round);
    ballot.fields.ciphertexts.swap(0, 1);
    assert_eq!(
        poll.check(&resigned(ballot, &vote)),
        Err(BallotError::InvalidProof)
    );
}

#[test]
fn a_vote_encrypted_to_another_rounds_key_is_refused() {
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
fn a_question_the_round_does_not_have_is_refused() {
    let poll = Poll::new();
    let vote = poll.alices_vote(1, 1);
    let mut ballot = poll.alices_ballot();
    for question_number in [0, 4, u32::MAX] {
        ballot.fields.question_number = question_number;
        assert_eq!(
            poll.check(&resigned(ballot.clone(), &vote)),
            Err(BallotError::NoSuchQuestion)
        );
    }
}

#[test]
fn a_ballot_moved_to_another_question_is_refused() {
    let poll = Poll::new();
    let mut ballot = poll.alices_ballot();
    ballot.fields.question_number = 2;
    assert_eq!(poll.check(&ballot), Err(BallotError::InvalidSignature));
}

#[test]
fn the_owner_cannot_reuse_a_proof_for_another_question() {
    let poll = Poll::new();
    let vote = poll.alices_vote(1, 1);
    let mut ballot = vote.ballot(&poll.round);
    ballot.fields.question_number = 2;
    assert_eq!(
        poll.check(&resigned(ballot, &vote)),
        Err(BallotError::InvalidProof)
    );
}

#[test]
fn a_ballot_moved_to_another_round_is_refused() {
    let poll = Poll::new();
    let later_round = poll.later_round();
    let vote = poll.alices_vote(1, 1);
    let ballot = vote.ballot(&poll.round);
    assert_eq!(poll.check(&ballot), Ok(vote.fields.nullifier));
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
        resigned(renamed, &vote).check(&later_round, &ea_pk(), verifying_key()),
        Err(BallotError::InvalidProof)
    );
}

#[test]
fn someone_elses_signature_is_refused() {
    let poll = Poll::new();
    let bobs_vote = prove_vote(&poll.voter_list, &bob(), 2, &poll.round, 1, 1);
    let ballot = poll.alices_ballot();
    assert_eq!(
        poll.check(&resigned(ballot.clone(), &bobs_vote)),
        Err(BallotError::InvalidSignature)
    );

    let mut with_bobs_key = ballot;
    with_bobs_key.fields.randomized_key = bobs_vote.fields.randomized_key.clone();
    assert_eq!(
        poll.check(&resigned(with_bobs_key, &bobs_vote)),
        Err(BallotError::InvalidProof)
    );
}

#[test]
fn a_viewing_key_is_not_enough_to_vote() {
    let poll = Poll::new();
    let alices_vote = poll.alices_vote(1, 1);
    let thief = Person::new(9);
    let thiefs_key = thief
        .signing_key
        .randomize(&spend_auth_randomizer(&random_scalar()));

    let mut ballot = alices_vote.ballot(&poll.round);
    let message = message_to_sign(ballot.round_id, &ballot.fields);
    ballot.signature = sign(&thiefs_key, &message);
    assert_eq!(poll.check(&ballot), Err(BallotError::InvalidSignature));

    let thiefs_public_key =
        zns_voting_circuit::backend::orchard::primitives::redpallas::VerificationKey::from(
            &thiefs_key,
        );
    ballot.fields.randomized_key = RandomizedKey::try_from(thiefs_public_key).unwrap();
    let message = message_to_sign(ballot.round_id, &ballot.fields);
    ballot.signature = sign(&thiefs_key, &message);
    assert_eq!(poll.check(&ballot), Err(BallotError::InvalidProof));
}

#[test]
fn a_proof_for_another_voter_list_is_refused() {
    let poll = Poll::new();
    let mallorys_list = VoterList::new(&[bob().address(0)]);
    let vote = prove_vote(&mallorys_list, &bob(), 0, &poll.round, 1, 1);
    let ballot = vote.ballot(&poll.round);
    assert_eq!(poll.check(&ballot), Err(BallotError::InvalidProof));
}

#[test]
fn a_changed_nullifier_or_proof_is_refused() {
    let poll = Poll::new();
    let vote = poll.alices_vote(1, 1);
    let ballot = vote.ballot(&poll.round);

    let mut another_nullifier = vote.ballot(&poll.round);
    another_nullifier.fields.nullifier += pallas::Base::one();
    assert_eq!(
        poll.check(&resigned(another_nullifier, &vote)),
        Err(BallotError::InvalidProof)
    );

    let mut bytes = ballot.to_bytes();
    bytes[BALLOT_SIZE - 64 - 1] ^= 1;
    let changed_proof = Ballot::from_bytes(&bytes).unwrap();
    assert_eq!(poll.check(&changed_proof), Err(BallotError::InvalidProof));
}
