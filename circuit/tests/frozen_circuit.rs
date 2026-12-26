mod support;

use std::{fs, path::PathBuf};

use support::fixtures::*;
use zns_voting_circuit::backend::halo2_proofs::dev::CircuitCost;
use zns_voting_circuit::backend::pasta_curves::vesta;
use zns_voting_circuit::name_vote::{
    NameVoteCircuit, NameVoteProof, NameVoteProvingKey, NameVoteStatement, NameVoteVerifyingKey,
    CIRCUIT_SIZE_LOG2, PROOF_SIZE, STATEMENT_SIZE,
};

fn frozen_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/frozen")
        .join(name)
}

fn key_fingerprint() -> String {
    let description = NameVoteVerifyingKey::build().description();
    let hash = blake2b_simd::Params::new()
        .hash_length(32)
        .hash(description.as_bytes());
    format!("{}\n", hash.to_hex())
}

#[test]
fn circuit_key_is_frozen() {
    let frozen = fs::read_to_string(frozen_file("verifying_key_fingerprint.txt")).unwrap();
    assert_eq!(key_fingerprint(), frozen);
}

#[test]
fn saved_vote_is_still_accepted() {
    let saved = fs::read(frozen_file("alices_vote.bin")).unwrap();
    let (statement, proof) = saved.split_at(STATEMENT_SIZE);
    let statement = NameVoteStatement::from_bytes(statement.try_into().unwrap()).unwrap();
    let proof = NameVoteProof::try_from(proof).unwrap();
    NameVoteVerifyingKey::build()
        .verify(&statement, &proof)
        .unwrap();
    assert_eq!(statement.poll_id, poll_id("poll"));
}

#[test]
fn proof_size_matches_the_circuit() {
    let circuit = NameVoteCircuit::default();
    let cost = CircuitCost::<vesta::Point, _>::measure(CIRCUIT_SIZE_LOG2, &circuit);
    assert_eq!(usize::from(cost.proof_size(1)), PROOF_SIZE);
}

#[test]
#[ignore = "overwrites the frozen files"]
fn rewrite_frozen_files() {
    fs::write(
        frozen_file("verifying_key_fingerprint.txt"),
        key_fingerprint(),
    )
    .unwrap();
    let (statement, proof) = NameVoteProvingKey::build()
        .prove(
            &VoterList::example().witness(&alice(), 0),
            poll_id("poll"),
            system_rng(),
        )
        .unwrap();
    let saved = [statement.to_bytes().as_slice(), proof.as_bytes()].concat();
    fs::write(frozen_file("alices_vote.bin"), saved).unwrap();
}
