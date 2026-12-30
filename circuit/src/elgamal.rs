//! ElGamal on Pallas with Orchard's `SpendAuthG`, as in vote-sdk's `crypto/elgamal`.
//!
//! Only what a vote needs: the round's key, a ciphertext, and encrypting one bit.

use core::fmt;

use rand::CryptoRng;

use crate::backend::composition::OrchardFixedBasesFull;
use crate::backend::halo2_gadgets::ecc::chip::FixedPoint;
use crate::backend::pasta_curves::{
    arithmetic::CurveAffine,
    group::{
        ff::{Field, PrimeField},
        Curve, GroupEncoding,
    },
    pallas,
};

pub const CIPHERTEXT_SIZE: usize = 64;

/// `G`: Orchard's `SpendAuthG`, the generator of vote-sdk's `elgamal.PallasGenerator`.
pub fn generator() -> pallas::Affine {
    FixedPoint::generator(&OrchardFixedBasesFull::SpendAuthG)
}

/// The key a round's votes are encrypted to. Never the identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EaPk(pallas::Affine);

impl EaPk {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, ElGamalError> {
        point_from_bytes(bytes).map(Self)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn point(&self) -> pallas::Affine {
        self.0
    }
}

/// What hides one bit. Never zero. Whoever sees it can read the bit.
#[derive(Clone, Copy)]
pub struct Randomness(pallas::Base);

impl Randomness {
    pub fn random(mut rng: impl CryptoRng) -> Self {
        loop {
            if let Some(randomness) = Self::from_field(pallas::Base::random(&mut rng)) {
                return randomness;
            }
        }
    }

    /// Nothing for zero.
    pub fn from_field(value: pallas::Base) -> Option<Self> {
        (!bool::from(value.is_zero())).then_some(Self(value))
    }

    pub(crate) fn value(&self) -> pallas::Base {
        self.0
    }
}

impl fmt::Debug for Randomness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Randomness(hidden)")
    }
}

/// One encrypted bit. Neither point is the identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    c1: pallas::Affine,
    c2: pallas::Affine,
}

impl Ciphertext {
    pub fn c1(&self) -> pallas::Affine {
        self.c1
    }

    pub fn c2(&self) -> pallas::Affine {
        self.c2
    }

    /// vote-sdk's encoding: `c1` then `c2`, each compressed.
    pub fn to_bytes(&self) -> [u8; CIPHERTEXT_SIZE] {
        let mut bytes = [0; CIPHERTEXT_SIZE];
        bytes[..32].copy_from_slice(&self.c1.to_bytes());
        bytes[32..].copy_from_slice(&self.c2.to_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8; CIPHERTEXT_SIZE]) -> Result<Self, ElGamalError> {
        let half = |at: usize| -> [u8; 32] { core::array::from_fn(|offset| bytes[at + offset]) };
        Ok(Self {
            c1: point_from_bytes(half(0))?,
            c2: point_from_bytes(half(32))?,
        })
    }

    /// `c1.x`, `c1.y`, `c2.x`, `c2.y`.
    pub(crate) fn coordinates(&self) -> [pallas::Base; 4] {
        let [c1_x, c1_y] = coordinates(self.c1);
        let [c2_x, c2_y] = coordinates(self.c2);
        [c1_x, c1_y, c2_x, c2_y]
    }
}

/// `c1 = [r] G` and `c2 = [bit] G + [r] ea_pk`.
///
/// Nothing if `c2` would be the identity. Random `r` does not give that.
pub fn encrypt(ea_pk: &EaPk, bit: bool, randomness: &Randomness) -> Option<Ciphertext> {
    let generator = pallas::Point::from(generator());
    let r = base_to_scalar(randomness.value());
    let c1 = generator * r;
    let mask = ea_pk.0 * r;
    let c2 = if bit { generator + mask } else { mask };
    Some(Ciphertext {
        c1: non_identity(c1.to_affine())?,
        c2: non_identity(c2.to_affine())?,
    })
}

/// The circuit multiplies by a base field element. Every one fits the scalar field.
fn base_to_scalar(value: pallas::Base) -> pallas::Scalar {
    Option::from(pallas::Scalar::from_repr(value.to_repr()))
        .expect("the base field is the smaller one")
}

fn non_identity(point: pallas::Affine) -> Option<pallas::Affine> {
    Option::<pallas::Affine>::from(point.coordinates().map(|_| point))
}

fn coordinates(point: pallas::Affine) -> [pallas::Base; 2] {
    let coordinates = point.coordinates().expect("not the identity");
    [*coordinates.x(), *coordinates.y()]
}

fn point_from_bytes(bytes: [u8; 32]) -> Result<pallas::Affine, ElGamalError> {
    let point = Option::<pallas::Affine>::from(pallas::Affine::from_bytes(&bytes));
    non_identity(point.ok_or(ElGamalError::InvalidPoint)?).ok_or(ElGamalError::IdentityPoint)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ElGamalError {
    InvalidPoint,
    IdentityPoint,
}

impl fmt::Display for ElGamalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPoint => "the bytes are not a point of the curve",
            Self::IdentityPoint => "the point is the identity",
        })
    }
}

impl std::error::Error for ElGamalError {}
