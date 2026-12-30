mod support;

use support::fixtures::*;
use zns_voting_circuit::backend::pasta_curves::{
    arithmetic::CurveAffine, group::ff::PrimeField, pallas,
};
use zns_voting_circuit::{
    elgamal::{encrypt, Randomness},
    hashes::{
        voter_entry_hash, voter_tree_parent, BALLOT_SIGNATURE_LABEL, NULLIFIER_LABEL,
        POLL_ID_LABEL, ROUND_LABEL, VOTER_ENTRY_LABEL,
    },
    name_vote::{NameVoteWitness, VoterTreePath, VOTER_TREE_DEPTH},
};

fn decimal(element: pallas::Base) -> String {
    let mut digits = vec![0u8];
    for byte in element.to_repr().iter().rev() {
        let mut carry = u32::from(*byte);
        for digit in &mut digits {
            let value = u32::from(*digit) * 256 + carry;
            *digit = (value % 10) as u8;
            carry = value / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    digits
        .iter()
        .rev()
        .map(|digit| char::from(b'0' + digit))
        .collect()
}

fn frozen_values() -> String {
    let address = alice().address(7);
    let entry = voter_entry_hash(5, &address);
    let path = VoterTreePath::new(5, [pallas::Base::zero(); VOTER_TREE_DEPTH]).unwrap();
    let witness = NameVoteWitness::new(
        alice().viewing_key,
        address,
        path,
        random_scalar(),
        hidden_vote(None),
    )
    .unwrap();
    let nullifier = witness.statement(pallas::Base::from(9)).unwrap().nullifier;
    let hidden = Vote::new(&witness, pallas::Base::from(9)).hidden;
    let randomness = Randomness::from_field(pallas::Base::from(11)).unwrap();
    let [not_voted_for, voted_for] =
        [false, true].map(|bit| encrypt(&ea_pk(), bit, &randomness).unwrap());
    let c1 = not_voted_for.c1().coordinates().unwrap();
    let c2_of_0 = not_voted_for.c2().coordinates().unwrap();
    let c2_of_1 = voted_for.c2().coordinates().unwrap();
    assert_eq!(not_voted_for.c1(), voted_for.c1());
    let key = ea_pk().point().coordinates().unwrap();
    let g_d = hidden.g_d.coordinates().unwrap();
    let pk_d = hidden.pk_d.coordinates().unwrap();
    [
        ("parent(1, 2)", voter_tree_parent(1.into(), 2.into())),
        ("empty parent", voter_tree_parent(0.into(), 0.into())),
        ("entry(5, address)", entry),
        ("nullifier(nk, 9, 5)", nullifier),
        ("g_d.x", *g_d.x()),
        ("g_d.y", *g_d.y()),
        ("pk_d.x", *pk_d.x()),
        ("pk_d.y", *pk_d.y()),
        ("nk", hidden.nk),
        ("ea_pk.x = ([13] G).x", *key.x()),
        ("ea_pk.y", *key.y()),
        ("encrypt(ea_pk, bit, 11).c1.x", *c1.x()),
        ("encrypt(ea_pk, bit, 11).c1.y", *c1.y()),
        ("encrypt(ea_pk, 0, 11).c2.x", *c2_of_0.x()),
        ("encrypt(ea_pk, 0, 11).c2.y", *c2_of_0.y()),
        ("encrypt(ea_pk, 1, 11).c2.x", *c2_of_1.x()),
        ("encrypt(ea_pk, 1, 11).c2.y", *c2_of_1.y()),
    ]
    .map(|(name, value)| format!("{name} = {}\n", decimal(value)))
    .concat()
}

#[test]
fn hash_values_are_frozen() {
    assert_eq!(frozen_values(), include_str!("frozen/hashes.txt"));
}

#[test]
fn labels_are_the_agreed_ones() {
    assert_eq!(ROUND_LABEL, b"ZNS_Name_Vote_Rd");
    assert_eq!(POLL_ID_LABEL, b"ZNS_Name_Vote_Id");
    assert_eq!(BALLOT_SIGNATURE_LABEL, b"ZNS_Name_Vote_Sg");
    assert_eq!(VOTER_ENTRY_LABEL, b"ZNS_Name_Vote_Lf");
    assert_eq!(NULLIFIER_LABEL, b"ZNS_Name_Vote_Nf");
}

#[test]
fn every_input_changes_the_hash() {
    let entry = voter_entry_hash(0, &alice().address(7));
    assert_ne!(entry, voter_entry_hash(1, &alice().address(7)));
    assert_ne!(entry, voter_entry_hash(0, &alice().address(8)));
    assert_ne!(entry, voter_entry_hash(0, &bob().address(7)));
    let parent = voter_tree_parent(1.into(), 2.into());
    assert_ne!(parent, voter_tree_parent(2.into(), 1.into()));
    assert_ne!(parent, voter_tree_parent(1.into(), 3.into()));
}
