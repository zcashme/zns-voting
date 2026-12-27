use std::{fmt, future::Future};

use crate::backend::pasta_curves::pallas;

/// The one connection the SDK has: to the voting server.
///
/// The round itself comes from the wallet when it opens the session.
pub trait VotingServer: Send + Sync {
    /// Every name on the round's voter list with the address it had at the snapshot.
    ///
    /// The SDK does not trust the answer. It rebuilds the root and compares it with the round's.
    fn voter_list(
        &self,
        round_id: pallas::Base,
    ) -> impl Future<Output = Result<Vec<(String, String)>, ServerUnreachable>> + Send;

    /// Sends [`BallotBatch::to_bytes`](zns_voting_circuit::ballot::BallotBatch::to_bytes).
    fn submit_batch(
        &self,
        batch: &[u8],
    ) -> impl Future<Output = Result<Submission, ServerUnreachable>> + Send;

    /// Whether the round has counted a vote with this nullifier.
    fn is_counted(
        &self,
        round_id: pallas::Base,
        nullifier: pallas::Base,
    ) -> impl Future<Output = Result<bool, ServerUnreachable>> + Send;
}

impl<Server: VotingServer> VotingServer for std::sync::Arc<Server> {
    fn voter_list(
        &self,
        round_id: pallas::Base,
    ) -> impl Future<Output = Result<Vec<(String, String)>, ServerUnreachable>> + Send {
        self.as_ref().voter_list(round_id)
    }

    fn submit_batch(
        &self,
        batch: &[u8],
    ) -> impl Future<Output = Result<Submission, ServerUnreachable>> + Send {
        self.as_ref().submit_batch(batch)
    }

    fn is_counted(
        &self,
        round_id: pallas::Base,
        nullifier: pallas::Base,
    ) -> impl Future<Output = Result<bool, ServerUnreachable>> + Send {
        self.as_ref().is_counted(round_id, nullifier)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submission {
    Counted,
    Refused(Refusal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    UnknownRound,
    RoundEnded,
    /// A vote in the batch has a nullifier the round has already counted.
    NullifierUsed,
    Invalid,
}

/// No answer came back. The server may or may not have acted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerUnreachable;

impl fmt::Display for ServerUnreachable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the voting server did not answer")
    }
}

impl std::error::Error for ServerUnreachable {}
