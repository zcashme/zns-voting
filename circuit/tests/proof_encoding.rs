mod support;

use support::fixtures::*;
use zns_voting_circuit::backend::pasta_curves::{
    group::{ff::PrimeField, Group, GroupEncoding},
    pallas,
};
use zns_voting_circuit::elgamal::EaPk;
use zns_voting_circuit::name_vote::{
    NameVoteProof, NameVoteProvingKey, NameVoteStatement, NameVoteVerifyingKey, ProvingError,
    StatementError, VerificationError, PROOF_SIZE,
};

fn proven_vote() -> (NameVoteStatement, NameVoteProof) {
    NameVoteProvingKey::build()
        .prove(
            &VoterList::example().witness(&alice(), 0),
            poll_id("poll"),
            system_rng(),
        )
        .unwrap()
}

#[test]
fn changed_proofs_are_refused() {
    let (statement, proof) = proven_vote();
    let verifying_key = NameVoteVerifyingKey::build();
    verifying_key.verify(&statement, &proof).unwrap();
    for position in (0..PROOF_SIZE).step_by(37).chain([PROOF_SIZE - 1]) {
        for bit in [0, 7] {
            let mut bytes = *proof.as_bytes();
            bytes[position] ^= 1 << bit;
            let changed = NameVoteProof::try_from(bytes.as_slice()).unwrap();
            assert_eq!(
                verifying_key.verify(&statement, &changed),
                Err(VerificationError::InvalidProof),
                "byte {position}, bit {bit}"
            );
        }
    }
}

#[test]
fn proofs_of_the_wrong_size_are_refused() {
    let bytes = [0; PROOF_SIZE + 32];
    for size in [
        0,
        1,
        PROOF_SIZE - 32,
        PROOF_SIZE - 1,
        PROOF_SIZE + 1,
        PROOF_SIZE + 32,
    ] {
        assert_eq!(
            NameVoteProof::try_from(&bytes[..size]),
            Err(VerificationError::WrongProofSize),
            "size {size}"
        );
    }
}

#[test]
fn invented_proofs_are_refused() {
    let (statement, _) = proven_vote();
    let verifying_key = NameVoteVerifyingKey::build();
    for byte in [0x00, 0x01, 0x7f, 0xff] {
        let invented = NameVoteProof::try_from([byte; PROOF_SIZE].as_slice()).unwrap();
        assert_eq!(
            verifying_key.verify(&statement, &invented),
            Err(VerificationError::InvalidProof)
        );
    }
}

#[test]
fn proof_belongs_to_one_statement() {
    let (statement, proof) = proven_vote();
    let verifying_key = NameVoteVerifyingKey::build();
    let another_vote = VoterList::example()
        .witness(&alice(), 0)
        .statement(poll_id("another poll"))
        .unwrap();
    let changes: [fn(&mut NameVoteStatement, NameVoteStatement); 8] = [
        |statement, _| statement.voter_list_root += pallas::Base::one(),
        |statement, another| statement.poll_id = another.poll_id,
        |statement, another| statement.nullifier = another.nullifier,
        |statement, another| statement.randomized_key = another.randomized_key,
        |statement, another| statement.ciphertexts = another.ciphertexts,
        |statement, another| statement.ciphertexts[7] = another.ciphertexts[7],
        |statement, _| statement.ciphertexts.swap(0, 1),
        |statement, _| {
            let mut negated = statement.ea_pk.to_bytes();
            negated[31] ^= 0x80;
            statement.ea_pk = EaPk::from_bytes(negated).unwrap();
        },
    ];
    for change in changes {
        let mut changed = statement.clone();
        change(&mut changed, another_vote.clone());
        assert_eq!(
            verifying_key.verify(&changed, &proof),
            Err(VerificationError::InvalidProof)
        );
    }
}

#[test]
fn statement_has_exactly_one_encoding() {
    let (statement, _) = proven_vote();
    let bytes = statement.to_bytes();
    assert_eq!(NameVoteStatement::from_bytes(&bytes), Ok(statement));

    let modulus_minus_one = (-pallas::Base::one()).to_repr();
    for field_element in 0..3 {
        let mut second_form = bytes;
        let mut carry = 1;
        for offset in 0..32 {
            let sum = u16::from(modulus_minus_one[offset]) + carry;
            second_form[field_element * 32 + offset] = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(
            NameVoteStatement::from_bytes(&second_form),
            Err(StatementError::NonCanonicalFieldElement)
        );
    }

    let mut not_a_key = bytes;
    not_a_key[96..128].fill(0xff);
    assert_eq!(
        NameVoteStatement::from_bytes(&not_a_key),
        Err(StatementError::InvalidRandomizedKey)
    );

    let identity = [0; 32];
    let not_on_the_curve = {
        let mut bytes = [0xff; 32];
        bytes[31] = 0x7f;
        bytes
    };
    for point in [identity, not_on_the_curve] {
        let mut no_ea_pk = bytes;
        no_ea_pk[128..160].copy_from_slice(&point);
        assert_eq!(
            NameVoteStatement::from_bytes(&no_ea_pk),
            Err(StatementError::InvalidEaPk)
        );
        for point_number in 0..16 {
            let mut no_ciphertext = bytes;
            no_ciphertext[160 + 32 * point_number..][..32].copy_from_slice(&point);
            assert_eq!(
                NameVoteStatement::from_bytes(&no_ciphertext),
                Err(StatementError::InvalidCiphertext)
            );
        }
    }
}

#[test]
fn identity_signing_key_is_refused() {
    let identity = pallas::Point::identity().to_bytes();
    let mut bytes = proven_vote().0.to_bytes();
    bytes[96..128].copy_from_slice(&identity);
    assert_eq!(
        NameVoteStatement::from_bytes(&bytes),
        Err(StatementError::IdentityRandomizedKey)
    );

    let secret = alice().spend_authorizing_scalar;
    let witness = VoterList::example().witness_with_randomizer(&alice(), 0, -secret);
    let refused = NameVoteProvingKey::build().prove(&witness, poll_id("poll"), system_rng());
    assert!(matches!(
        refused,
        Err(ProvingError::Statement(
            StatementError::IdentityRandomizedKey
        ))
    ));
}
