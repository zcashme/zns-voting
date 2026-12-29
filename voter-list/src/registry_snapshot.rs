use std::{collections::BTreeMap, fmt};

use crate::backend::orchard::Address;
use crate::backend::pasta_curves::pallas;
use zcash_address::{
    unified::{self, Container, Receiver},
    ConversionError, TryFromAddress, ZcashAddress,
};
use zns_voting_circuit::hashes::voter_entry_hash;

pub use zcash_protocol::consensus::NetworkType as Network;

pub const MAX_NAME_LENGTH: usize = 63;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Voter {
    entry_number: u32,
    name: String,
    address: Address,
}

impl Voter {
    /// The voter's place in the sorted list, counted from 0.
    pub fn entry_number(&self) -> u32 {
        self.entry_number
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn address(&self) -> &Address {
        &self.address
    }

    pub fn entry_hash(&self) -> pallas::Base {
        voter_entry_hash(self.entry_number, &self.address)
    }
}

/// The names alive at one block. Whoever makes the snapshot leaves expired names out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrySnapshot {
    voters: Vec<Voter>,
    names_without_orchard_address: Vec<String>,
}

impl RegistrySnapshot {
    /// Takes each name without `.zec`, and the address the registry holds for it.
    pub fn new(
        network: Network,
        registrations: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, SnapshotError> {
        let mut orchard_address_by_name = BTreeMap::new();
        for (name, registered_address) in registrations {
            if !is_valid_name(&name) {
                return Err(SnapshotError::InvalidName(name));
            }
            let orchard_address = match orchard_part(network, &registered_address) {
                Ok(orchard_address) => orchard_address,
                Err(AddressError::Invalid) => return Err(SnapshotError::InvalidAddress(name)),
                Err(AddressError::WrongNetwork) => return Err(SnapshotError::WrongNetwork(name)),
            };
            if orchard_address_by_name.contains_key(&name) {
                return Err(SnapshotError::DuplicateName(name));
            }
            orchard_address_by_name.insert(name, orchard_address);
        }

        let mut snapshot = Self {
            voters: Vec::new(),
            names_without_orchard_address: Vec::new(),
        };
        for (name, orchard_address) in orchard_address_by_name {
            match orchard_address {
                Some(address) => {
                    let entry_number = u32::try_from(snapshot.voters.len())
                        .expect("no registry holds four billion names");
                    snapshot.voters.push(Voter {
                        entry_number,
                        name,
                        address,
                    });
                }
                None => snapshot.names_without_orchard_address.push(name),
            }
        }
        Ok(snapshot)
    }

    /// Sorted by the letters of the name.
    pub fn voters(&self) -> &[Voter] {
        &self.voters
    }

    /// These names cannot vote.
    pub fn names_without_orchard_address(&self) -> &[String] {
        &self.names_without_orchard_address
    }
}

fn is_valid_name(name: &str) -> bool {
    (1..=MAX_NAME_LENGTH).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

enum AddressError {
    Invalid,
    WrongNetwork,
}

fn orchard_part(
    network: Network,
    registered_address: &str,
) -> Result<Option<Address>, AddressError> {
    let address =
        ZcashAddress::try_from_encoded(registered_address).map_err(|_| AddressError::Invalid)?;
    match address.convert_if_network::<OrchardPart>(network) {
        Ok(OrchardPart(orchard_address)) => Ok(orchard_address),
        Err(ConversionError::IncorrectNetwork { .. }) => Err(AddressError::WrongNetwork),
        Err(ConversionError::Unsupported(_) | ConversionError::User(InvalidOrchardPart)) => {
            Err(AddressError::Invalid)
        }
    }
}

struct OrchardPart(Option<Address>);

struct InvalidOrchardPart;

type Converted = Result<OrchardPart, ConversionError<InvalidOrchardPart>>;

impl TryFromAddress for OrchardPart {
    type Error = InvalidOrchardPart;

    fn try_from_unified(_: Network, unified_address: unified::Address) -> Converted {
        let orchard_bytes = unified_address.items().into_iter().find_map(|receiver| {
            if let Receiver::Orchard(bytes) = receiver {
                Some(bytes)
            } else {
                None
            }
        });
        let Some(orchard_bytes) = orchard_bytes else {
            return Ok(Self(None));
        };
        Option::from(Address::from_raw_address_bytes(&orchard_bytes))
            .map(|address| Self(Some(address)))
            .ok_or(ConversionError::User(InvalidOrchardPart))
    }

    fn try_from_sprout(_: Network, _: [u8; 64]) -> Converted {
        Ok(Self(None))
    }

    fn try_from_sapling(_: Network, _: [u8; 43]) -> Converted {
        Ok(Self(None))
    }

    fn try_from_transparent_p2pkh(_: Network, _: [u8; 20]) -> Converted {
        Ok(Self(None))
    }

    fn try_from_transparent_p2sh(_: Network, _: [u8; 20]) -> Converted {
        Ok(Self(None))
    }

    fn try_from_tex(_: Network, _: [u8; 20]) -> Converted {
        Ok(Self(None))
    }
}

/// Each holds the name the snapshot was refused for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SnapshotError {
    InvalidName(String),
    DuplicateName(String),
    InvalidAddress(String),
    WrongNetwork(String),
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName(name) => write!(formatter, "{name:?} is not a valid name"),
            Self::DuplicateName(name) => write!(formatter, "{name} is registered twice"),
            Self::InvalidAddress(name) => write!(formatter, "the address of {name} is invalid"),
            Self::WrongNetwork(name) => {
                write!(formatter, "the address of {name} is for another network")
            }
        }
    }
}

impl std::error::Error for SnapshotError {}
