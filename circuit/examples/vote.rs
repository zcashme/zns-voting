use std::{error::Error, time::Instant};
use zns_voting_circuit::backend::spend_auth_randomizer;

use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zns_voting_circuit::backend::orchard::keys::{
    FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey,
};
use zns_voting_circuit::backend::pasta_curves::{group::ff::Field, pallas};
use zns_voting_circuit::name_vote::{
    NameVoteProvingKey, NameVoteVerifyingKey, NameVoteWitness, VoterTreePath, VOTER_TREE_DEPTH,
};

fn main() -> Result<(), Box<dyn Error>> {
    let spending_key = SpendingKey::from_bytes([7; 32]).unwrap();
    let viewing_key = FullViewingKey::from(&spending_key);
    let address = viewing_key.address_at(0u32, Scope::External);
    let name = pallas::Base::from(1);
    let poll_id = pallas::Base::from(2);
    let path = VoterTreePath::new(0, [pallas::Base::zero(); VOTER_TREE_DEPTH])?;
    let ballot = b"poll, answers, statement and proof";

    let mut rng = UnwrapErr(SysRng);
    let randomizer = pallas::Scalar::random(&mut rng);
    let witness = NameVoteWitness::new(viewing_key, address, name, path, randomizer)?;
    let proving_key = NameVoteProvingKey::build();
    let verifying_key = NameVoteVerifyingKey::build();
    let proving_started = Instant::now();
    let (statement, proof) = proving_key.prove(&witness, poll_id, rng)?;
    let proving_time = proving_started.elapsed();
    let signature = SpendAuthorizingKey::from(&spending_key)
        .randomize(&spend_auth_randomizer(&randomizer))
        .sign(rng, ballot);

    let checking_started = Instant::now();
    verifying_key.verify(&statement, &proof)?;
    let checking_time = checking_started.elapsed();
    statement
        .randomized_key
        .as_verification_key()
        .verify(ballot, &signature)?;
    println!(
        "accepted: {} byte proof, proved in {proving_time:.0?}, checked in {checking_time:.1?}",
        proof.as_bytes().len()
    );
    Ok(())
}
