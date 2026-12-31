use ed25519_dalek::{Signature, VerifyingKey};
use zns_voting_circuit::{
    backend::pasta_curves::group::ff::PrimeField, elgamal::EaPk, poll::Round,
};

const SIGNED_ROUND_LABEL: &[u8; 16] = b"ZNS_Name_Vote_Au";

pub fn round_message_to_sign(round: &Round, ea_pk: &EaPk) -> Vec<u8> {
    let mut message = SIGNED_ROUND_LABEL.to_vec();
    message.extend(round.id().to_repr());
    message.extend(ea_pk.to_bytes());
    message
}

pub(crate) fn is_signed_by_any(
    trusted_keys: &[[u8; 32]],
    round: &Round,
    ea_pk: &EaPk,
    signature: &[u8; 64],
) -> bool {
    let message = round_message_to_sign(round, ea_pk);
    let signature = Signature::from_bytes(signature);
    trusted_keys
        .iter()
        .filter_map(|key| VerifyingKey::from_bytes(key).ok())
        .any(|key| key.verify_strict(&message, &signature).is_ok())
}
