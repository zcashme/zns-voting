//! The proof, curve and Orchard crates, from whichever family the wallet picked.
//!
//! Nothing else in the workspace names one of these crates. Exactly one of the `zakura` and
//! `lrz` features must be on.

#[cfg(all(feature = "zakura", feature = "lrz"))]
compile_error!(
    "the `zakura` and `lrz` features are both on. Pick one: for `lrz`, set \
     `default-features = false` and `features = [\"lrz\"]`"
);

#[cfg(not(any(feature = "zakura", feature = "lrz")))]
compile_error!("turn on one backend feature: `zakura` (the default) or `lrz`");

#[cfg(feature = "lrz")]
mod lrz;
#[cfg(feature = "lrz")]
pub use lrz::*;

#[cfg(feature = "zakura")]
pub use voting_crypto_deps::{
    composition, halo2_gadgets, halo2_proofs, orchard, pasta_curves, sinsemilla, zip32,
};
/// The two families keep the inside of a key in different places. These read it on either.
#[cfg(feature = "zakura")]
pub use voting_crypto_deps::{
    diversified_base, nullifier_key, spend_auth_randomizer, spend_authorizing_scalar,
    transmission_key, transmission_point, viewing_randomness, CircuitValue,
};
