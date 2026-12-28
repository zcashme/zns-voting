//! Anonymous voting for owners of Zcash names. A wallet votes with [`VotingClient::vote`].

pub mod backend;
mod eligibility;
mod round_driver;
mod round_executor;
mod round_plan;
#[cfg(feature = "stand-in-server")]
pub mod stand_in_server;
mod storage;
#[cfg(test)]
mod tests;
mod vote;
mod vote_signer;
mod voting_client;
pub mod voting_server;

pub use vote_signer::{SigningDeclined, SigningRequest, VoteSigner};
pub use voting_client::{VotingClient, VotingError};
pub use voting_server::VotingServer;
/// Voting with ZEC instead of a name: Valar's crate, unchanged.
#[cfg(feature = "coinholder")]
pub use zcash_voting;
pub use zns_voter_list as voter_list;
pub use zns_voter_list::Network;
pub use zns_voting_circuit::{
    answers::{Answers, ChooseError},
    ballot,
    name_vote::NameVoteVerifyingKey,
    poll,
};
