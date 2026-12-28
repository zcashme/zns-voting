use std::future::Future;

use crate::backend::{
    orchard::keys::{FullViewingKey, SpendAuthorizingKey, SpendingKey},
    spend_auth_randomizer,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};

pub use crate::vote::SigningRequest;
pub use crate::voting_client::SigningDeclined;

/// What signs a wallet's votes. A [`SpendingKey`] does. A hardware wallet implements this for its
/// device, so that the spending key stays on it.
pub trait VoteSigner: Sync {
    fn viewing_key(&self) -> FullViewingKey;

    /// One signature per request, in their order.
    fn sign(
        &self,
        requests: &[SigningRequest],
    ) -> impl Future<Output = Result<Vec<[u8; 64]>, SigningDeclined>> + Send;
}

/// The key is only borrowed. The SDK never saves it.
impl VoteSigner for SpendingKey {
    fn viewing_key(&self) -> FullViewingKey {
        self.into()
    }

    async fn sign(&self, requests: &[SigningRequest]) -> Result<Vec<[u8; 64]>, SigningDeclined> {
        let spend_authorizing_key = SpendAuthorizingKey::from(self);
        let sign = |request: &SigningRequest| {
            let one_time_key =
                spend_authorizing_key.randomize(&spend_auth_randomizer(&request.randomizer));
            (&one_time_key.sign(UnwrapErr(SysRng), &request.message)).into()
        };
        Ok(requests.iter().map(sign).collect())
    }
}
