use std::{fmt, future::Future};

use crate::backend::pasta_curves::pallas;

pub trait VotingServer: Send + Sync {
    fn voter_list(
        &self,
        round_id: pallas::Base,
    ) -> impl Future<Output = Result<Vec<String>, ServerUnreachable>> + Send;

    fn submit_ballot(
        &self,
        ballot: &[u8],
    ) -> impl Future<Output = Result<Submission, ServerUnreachable>> + Send;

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
    ) -> impl Future<Output = Result<Vec<String>, ServerUnreachable>> + Send {
        self.as_ref().voter_list(round_id)
    }

    fn submit_ballot(
        &self,
        ballot: &[u8],
    ) -> impl Future<Output = Result<Submission, ServerUnreachable>> + Send {
        self.as_ref().submit_ballot(ballot)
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
    NullifierUsed,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerUnreachable;

impl fmt::Display for ServerUnreachable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the voting server did not answer")
    }
}

impl std::error::Error for ServerUnreachable {}
