use zcash_address::{
    unified::{self, Container, Receiver},
    ConversionError, TryFromAddress,
};

use crate::{backend::orchard::Address, Network};

/// The Orchard part of a unified address. `zcash_address` refuses every other kind of address.
pub(crate) struct OrchardPart(pub(crate) Address);

impl TryFromAddress for OrchardPart {
    type Error = &'static str;

    fn try_from_unified(
        _: Network,
        unified_address: unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        let orchard_bytes = unified_address
            .items()
            .into_iter()
            .find_map(|receiver| match receiver {
                Receiver::Orchard(bytes) => Some(bytes),
                _ => None,
            })
            .ok_or("the address has no Orchard part")?;
        Option::from(Address::from_raw_address_bytes(&orchard_bytes))
            .map(Self)
            .ok_or(ConversionError::User("the Orchard part is invalid"))
    }
}
