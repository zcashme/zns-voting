//! Casts one anonymous vote with the Zcash name `alice`.

use std::error::Error;

use zns_voting::{
    backend::orchard::keys::SpendingKey, stand_in_server::StandInServer, Network, VotingClient,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let spending_key = SpendingKey::from_bytes([1; 32]).unwrap();
    let voting_server = StandInServer::with_name("alice", &spending_key);
    let round = voting_server.round();

    let voting_client = VotingClient::open("votes.sqlite", Network::Main, voting_server.clone())?;
    let answers = round.answers().choose("Fund project X?", "Support")?;

    // Proves the key owns `alice` without telling the server which name voted.
    voting_client.vote("alice", &spending_key, &answers).await?;

    assert_eq!(voting_server.vote_count("Fund project X?", "Support"), 1);
    Ok(())
}
