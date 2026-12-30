mod support;

use support::{
    cell_tampering::{broken_rules_with_replacements, record_cells},
    fixtures::*,
    requirements::{broken_requirements, PublicValues, Requirement, Requirement::*},
};
use zns_voting_circuit::backend::pasta_curves::{
    group::{
        ff::{Field, PrimeField},
        Curve,
    },
    pallas,
};
use zns_voting_circuit::{elgamal, poll::MAX_OPTIONS};

fn alices_vote() -> Vote {
    Vote::new(&VoterList::example().witness(&alice(), 0), poll_id("poll"))
}

fn bobs_vote() -> Vote {
    Vote::new(&VoterList::example().witness(&bob(), 2), poll_id("poll"))
}

fn use_bobs_keys(vote: &mut Vote) {
    let bobs = bobs_vote();
    vote.hidden.ak = bobs.hidden.ak;
    vote.hidden.nk = bobs.hidden.nk;
    vote.hidden.rivk = bobs.hidden.rivk;
    vote.hidden.alpha = bobs.hidden.alpha;
    vote.public.rk = bobs.public.rk;
}

fn publish_matching_nullifier(vote: &mut Vote) {
    vote.public.nullifier = PublicValues::fitting(&vote.hidden, vote.public.poll_id).nullifier;
}

fn publish_matching_ciphertexts(vote: &mut Vote) {
    vote.public.ciphertexts = PublicValues::fitting(&vote.hidden, vote.public.poll_id).ciphertexts;
}

/// Alice claims these bits and publishes the ciphertexts that fit them.
fn vote_with_bits(bits: [i64; MAX_OPTIONS]) -> Vote {
    let mut vote = alices_vote();
    vote.hidden.bits = bits.map(|bit| {
        let magnitude = pallas::Base::from(bit.unsigned_abs());
        if bit < 0 {
            -magnitude
        } else {
            magnitude
        }
    });
    publish_matching_ciphertexts(&mut vote);
    vote
}

fn another_key() -> pallas::Affine {
    (pallas::Point::from(elgamal::generator()) * pallas::Scalar::from(99)).to_affine()
}

#[track_caller]
fn assert_refused(vote: &Vote, because: &[Requirement]) {
    assert_eq!(broken_requirements(&vote.hidden, &vote.public), because);
    assert!(!vote.is_accepted(), "the circuit accepts a broken vote");
}

#[test]
fn honest_votes_are_accepted() {
    for vote in [alices_vote(), bobs_vote()] {
        assert_eq!(broken_requirements(&vote.hidden, &vote.public), []);
        assert!(vote.is_accepted());
    }
}

#[test]
fn bob_cannot_claim_alices_entry_with_his_keys() {
    let mut vote = alices_vote();
    use_bobs_keys(&mut vote);
    publish_matching_nullifier(&mut vote);
    assert_refused(&vote, &[AddressIsMine]);
}

#[test]
fn a_viewing_key_with_one_wrong_part_is_refused() {
    let bobs = bobs_vote();

    let mut vote = alices_vote();
    vote.hidden.rivk = bobs.hidden.rivk;
    assert_refused(&vote, &[AddressIsMine]);

    let mut vote = alices_vote();
    vote.hidden.ak = bobs.hidden.ak;
    vote.hidden.alpha = bobs.hidden.alpha;
    vote.public.rk = bobs.public.rk;
    assert_refused(&vote, &[AddressIsMine]);
}

#[test]
fn points_off_the_curve_and_the_identity_are_refused() {
    let vote = alices_vote();
    let cells = record_cells(&vote.circuit(), vote.public_inputs());
    for section in ["witness ak", "witness g_d", "witness pk_d", "witness ea_pk"] {
        let positions: Vec<_> = cells
            .iter()
            .filter(|cell| cell.section == section)
            .map(|cell| cell.position)
            .collect();
        assert_eq!(positions.len(), 2, "{section} is one x and one y");
        for (coordinate, meaning) in [(0, "identity"), (1, "off the curve")] {
            let replacements = positions
                .iter()
                .map(|position| (*position, pallas::Base::from(coordinate)))
                .collect();
            let broken_rules =
                broken_rules_with_replacements(&vote.circuit(), vote.public_inputs(), replacements);
            assert!(
                broken_rules
                    .iter()
                    .any(|rule| rule.contains("witness non-identity point")),
                "{section}, {meaning}: {broken_rules:?}"
            );
        }
    }
}

#[test]
fn a_number_the_list_did_not_give_is_refused() {
    // Entries 0 and 1 are both Alice's, at one address. Neither can use the other's number,
    // Bob's, or one that no entry has.
    for (position, claimed) in [(0, 1), (1, 0), (0, 2), (0, 999), (0, 1 << 20)] {
        let witness = VoterList::example().witness(&alice(), position);
        let mut vote = Vote::new(&witness, poll_id("poll"));
        vote.hidden.entry_number = pallas::Base::from(claimed);
        publish_matching_nullifier(&mut vote);
        assert_refused(&vote, &[EntryIsListed]);
    }
}

#[test]
fn alices_number_with_bobs_address_is_refused() {
    let mut vote = bobs_vote();
    let alices = alices_vote().hidden;
    vote.hidden.entry_number = alices.entry_number;
    vote.hidden.is_right_child = alices.is_right_child;
    vote.hidden.siblings = alices.siblings;
    publish_matching_nullifier(&mut vote);
    assert_refused(&vote, &[EntryIsListed]);
}

#[test]
fn a_path_with_one_wrong_step_is_refused() {
    for level in 0..20 {
        let mut vote = alices_vote();
        vote.hidden.siblings[level] = pallas::Base::from(5);
        assert_refused(&vote, &[EntryIsListed]);

        let mut vote = alices_vote();
        vote.hidden.is_right_child[level] ^= true;
        assert_refused(&vote, &[EntryIsListed]);
    }
}

#[test]
fn another_list_is_refused() {
    let mut vote = alices_vote();
    vote.public.root = VoterList::new(&[bob().address(0)]).root();
    assert_refused(&vote, &[EntryIsListed]);
}

#[test]
fn an_invented_nullifier_is_refused() {
    let mut vote = alices_vote();
    vote.public.nullifier = pallas::Base::random(&mut system_rng());
    assert_refused(&vote, &[NullifierIsRight]);
}

#[test]
fn a_vote_moved_to_another_poll_is_refused() {
    let mut vote = alices_vote();
    vote.public.poll_id = poll_id("another poll");
    assert_refused(&vote, &[NullifierIsRight]);
}

#[test]
fn using_up_another_entrys_vote_is_refused() {
    let mut vote = alices_vote();
    vote.public.nullifier = bobs_vote().public.nullifier;
    assert_refused(&vote, &[NullifierIsRight]);
}

#[test]
fn a_second_nullifier_from_another_key_is_refused() {
    let mut vote = alices_vote();
    vote.hidden.nk = bobs_vote().hidden.nk;
    publish_matching_nullifier(&mut vote);
    assert_refused(&vote, &[AddressIsMine]);
}

#[test]
fn bob_cannot_sign_for_alice() {
    let bobs = bobs_vote();
    let mut vote = alices_vote();
    vote.public.rk = bobs.public.rk;
    assert_refused(&vote, &[SigningKeyIsMine]);
    vote.hidden.alpha = bobs.hidden.alpha;
    assert_refused(&vote, &[SigningKeyIsMine]);
}

#[test]
fn a_signing_key_with_one_wrong_coordinate_is_refused() {
    for coordinate in [0, 1] {
        let mut vote = alices_vote();
        vote.public.rk[coordinate] += pallas::Base::one();
        assert_refused(&vote, &[SigningKeyIsMine]);
    }
    let mut vote = alices_vote();
    vote.public.rk[1] = -vote.public.rk[1];
    assert_refused(&vote, &[SigningKeyIsMine]);
}

#[test]
fn a_vote_for_any_one_option_or_for_none_is_accepted() {
    let mut bits = [0; MAX_OPTIONS];
    assert_eq!(
        vote_with_bits(bits).hidden.bits,
        [pallas::Base::zero(); MAX_OPTIONS]
    );
    assert!(vote_with_bits(bits).is_accepted(), "a vote for no option");
    for option in 0..MAX_OPTIONS {
        bits = [0; MAX_OPTIONS];
        bits[option] = 1;
        let vote = vote_with_bits(bits);
        assert_eq!(broken_requirements(&vote.hidden, &vote.public), []);
        assert!(vote.is_accepted(), "a vote for option {option}");
    }
}

#[test]
fn a_vote_for_two_options_is_refused() {
    assert_refused(&vote_with_bits([1, 1, 0, 0, 0, 0, 0, 0]), &[AtMostOneBit]);
    assert_refused(&vote_with_bits([1, 0, 0, 0, 0, 0, 0, 1]), &[AtMostOneBit]);
    assert_refused(&vote_with_bits([1; MAX_OPTIONS]), &[AtMostOneBit]);
}

#[test]
fn a_bit_that_is_not_0_or_1_is_refused() {
    let both = [BitsAreEncrypted, AtMostOneBit];
    assert_refused(&vote_with_bits([2, 0, 0, 0, 0, 0, 0, 0]), &both);
    assert_refused(&vote_with_bits([500, 0, 0, 0, 0, 0, 0, 0]), &both);
    assert_refused(&vote_with_bits([-1, 0, 0, 0, 0, 0, 0, 0]), &both);
    // These add up to 0 or 1, so only the bit rule is broken.
    assert_refused(
        &vote_with_bits([-1, 1, 1, 0, 0, 0, 0, 0]),
        &[BitsAreEncrypted],
    );
    assert_refused(
        &vote_with_bits([2, -1, 0, 0, 0, 0, 0, 0]),
        &[BitsAreEncrypted],
    );
    assert_refused(
        &vote_with_bits([500, -500, 0, 0, 0, 0, 0, 0]),
        &[BitsAreEncrypted],
    );
}

#[test]
fn randomness_of_zero_is_refused() {
    for option in 0..MAX_OPTIONS {
        let mut vote = alices_vote();
        vote.hidden.randomness[option] = pallas::Base::zero();
        publish_matching_ciphertexts(&mut vote);
        assert_refused(&vote, &[BitsAreEncrypted]);
    }
}

#[test]
fn a_ciphertext_of_another_bit_is_refused() {
    // Alice votes for option 0. She cannot publish that and prove she voted for none, or the
    // other way round.
    let honest = alices_vote();
    let mut vote = honest.clone();
    vote.hidden.bits[0] = pallas::Base::zero();
    assert_refused(&vote, &[BitsAreEncrypted]);

    let mut vote = vote_with_bits([0; MAX_OPTIONS]);
    vote.hidden.bits[0] = pallas::Base::one();
    assert_refused(&vote, &[BitsAreEncrypted]);

    let mut vote = honest;
    vote.hidden.randomness[3] += pallas::Base::one();
    assert_refused(&vote, &[BitsAreEncrypted]);
}

#[test]
fn ciphertexts_in_another_order_are_refused() {
    let mut vote = alices_vote();
    vote.public.ciphertexts.swap(0, 1);
    assert_refused(&vote, &[BitsAreEncrypted]);
    let mut vote = alices_vote();
    vote.public.ciphertexts.swap(2, 7);
    assert_refused(&vote, &[BitsAreEncrypted]);
}

#[test]
fn a_ciphertext_with_one_wrong_coordinate_is_refused() {
    for option in [0, MAX_OPTIONS - 1] {
        for coordinate in 0..4 {
            let mut vote = alices_vote();
            vote.public.ciphertexts[option][coordinate] += pallas::Base::one();
            assert_refused(&vote, &[BitsAreEncrypted]);
        }
        for y in [1, 3] {
            let mut vote = alices_vote();
            vote.public.ciphertexts[option][y] = -vote.public.ciphertexts[option][y];
            assert_refused(&vote, &[BitsAreEncrypted]);
        }
    }
}

#[test]
fn a_vote_encrypted_to_another_key_is_refused() {
    // The wallet encrypts to its own key and says so: the public key is not the round's, which
    // the server sees. Here the wallet lies about the key instead.
    let mut vote = alices_vote();
    vote.hidden.ea_pk = another_key();
    publish_matching_ciphertexts(&mut vote);
    assert_refused(&vote, &[BitsAreEncrypted]);

    let mut vote = alices_vote();
    let honest_key = vote.hidden.ea_pk;
    vote.hidden.ea_pk = another_key();
    publish_matching_ciphertexts(&mut vote);
    vote.hidden.ea_pk = honest_key;
    assert_refused(&vote, &[BitsAreEncrypted]);

    let mut vote = alices_vote();
    vote.public.ea_pk[1] = -vote.public.ea_pk[1];
    assert_refused(&vote, &[BitsAreEncrypted]);
}

#[test]
fn a_voter_who_knows_an_answers_bits_and_randomness_can_cast_it() {
    // The proof says two things that share no hidden value: who may vote, and what the
    // ciphertexts hold. Bob's answer in Alice's vote is Alice voting as Bob did. Without the
    // randomness of his ciphertexts she cannot: see `a_ciphertext_of_another_bit_is_refused`.
    let (mut vote, bobs) = (alices_vote(), bobs_vote());
    vote.hidden.bits = bobs.hidden.bits;
    vote.hidden.randomness = bobs.hidden.randomness;
    vote.public.ciphertexts = bobs.public.ciphertexts;
    assert_eq!(broken_requirements(&vote.hidden, &vote.public), []);
    assert!(vote.is_accepted());

    let mut vote = alices_vote();
    vote.public.ciphertexts = bobs.public.ciphertexts;
    assert_refused(&vote, &[BitsAreEncrypted]);
}

#[test]
fn circuit_and_definition_agree_on_random_mixtures() {
    let voter_list = VoterList::example();
    let alices = Vote::new(&voter_list.witness(&alice(), 0), poll_id("first"));
    let others = [
        Vote::new(&voter_list.witness(&alice(), 1), poll_id("first")),
        Vote::new(&voter_list.witness(&bob(), 2), poll_id("second")),
    ];
    let takes: [fn(&mut Vote, &Vote); 16] = [
        |vote, other| vote.hidden.ak = other.hidden.ak,
        |vote, other| vote.hidden.nk = other.hidden.nk,
        |vote, other| vote.hidden.rivk = other.hidden.rivk,
        |vote, other| vote.hidden.alpha = other.hidden.alpha,
        |vote, other| vote.hidden.g_d = other.hidden.g_d,
        |vote, other| vote.hidden.pk_d = other.hidden.pk_d,
        |vote, other| vote.hidden.entry_number = other.hidden.entry_number,
        |vote, other| vote.hidden.is_right_child = other.hidden.is_right_child,
        |vote, other| vote.hidden.siblings = other.hidden.siblings,
        |vote, other| vote.public.root = other.public.root,
        |vote, other| vote.public.poll_id = other.public.poll_id,
        |vote, other| vote.public.nullifier = other.public.nullifier,
        |vote, other| vote.public.rk = other.public.rk,
        |vote, other| vote.hidden.bits = other.hidden.bits,
        |vote, other| vote.hidden.randomness = other.hidden.randomness,
        |vote, other| vote.public.ciphertexts = other.public.ciphertexts,
    ];
    let mut accepted_count = 0;
    let mut check = |other: &Vote, mixture: usize| {
        let mut vote = alices.clone();
        for (index, take) in takes.iter().enumerate() {
            if mixture >> index & 1 == 1 {
                take(&mut vote, other);
            }
        }
        let broken = broken_requirements(&vote.hidden, &vote.public);
        assert_eq!(
            vote.is_accepted(),
            broken.is_empty(),
            "mixture {mixture:016b}: {broken:?}"
        );
        accepted_count += usize::from(broken.is_empty());
    };
    let everything = (1 << takes.len()) - 1;
    for other in &others {
        check(other, 0);
        check(other, everything);
        check(other, 0b0100111000000);
        check(other, 0b1000000001000);
        for _ in 0..60 {
            let random = u64::from_le_bytes(
                pallas::Base::random(&mut system_rng()).to_repr()[..8]
                    .try_into()
                    .unwrap(),
            );
            check(other, random as usize & everything);
        }
    }
    assert!(accepted_count >= 6, "too few honest mixtures to compare");
}
