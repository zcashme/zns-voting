use zns_voting_circuit::name_vote::NameVoteVerifyingKey;

const FINGERPRINT: &str = "fa0e7f71f64fd22436b2730358af905ca88a3fd3663299130c5253f28b83742d";

#[test]
fn the_circuit_has_not_changed() {
    let circuit = NameVoteVerifyingKey::build().description();
    let fingerprint = blake2b_simd::Params::new()
        .hash_length(32)
        .hash(circuit.as_bytes());
    assert_eq!(fingerprint.to_hex().as_str(), FINGERPRINT);
}
