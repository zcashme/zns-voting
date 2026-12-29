//! A voting server that runs in memory, for tests and examples. It does what a chain must do
//! with a ballot: check it, refuse it after the round's end, refuse a used nullifier, count.

use std::{
    collections::HashMap,
    fmt,
    sync::{Mutex, MutexGuard},
};

use crate::backend::pasta_curves::{group::ff::PrimeField, pallas};
use zns_voting_circuit::{ballot::Ballot, name_vote::NameVoteVerifyingKey, poll::Round};

use crate::voting_server::{Refusal, ServerUnreachable, Submission, VotingServer};

pub struct StandInServer {
    round: Round,
    voter_list: Vec<String>,
    verifying_key: NameVoteVerifyingKey,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    now_seconds: u64,
    is_unreachable: bool,
    loses_next_reply: bool,
    counted_option_by_nullifier: HashMap<[u8; 32], (u32, u32)>,
    received_ballot_count: usize,
    voter_list_request_count: usize,
}

impl StandInServer {
    pub fn new(round: Round, voter_list: Vec<String>) -> Self {
        Self {
            round,
            voter_list,
            verifying_key: NameVoteVerifyingKey::build(),
            state: Mutex::default(),
        }
    }

    pub fn set_time(&self, now_seconds: u64) {
        self.state().now_seconds = now_seconds;
    }

    pub fn set_unreachable(&self, is_unreachable: bool) {
        self.state().is_unreachable = is_unreachable;
    }

    /// The next ballot is handled, but its sender never hears back.
    pub fn lose_next_reply(&self) {
        self.state().loses_next_reply = true;
    }

    pub fn received_ballot_count(&self) -> usize {
        self.state().received_ballot_count
    }

    pub fn voter_list_request_count(&self) -> usize {
        self.state().voter_list_request_count
    }

    /// For each question, how many votes each option has.
    pub fn totals(&self) -> Vec<Vec<u64>> {
        let questions = self.round.questions();
        let mut totals: Vec<_> = questions
            .iter()
            .map(|question| vec![0; question.options().len()])
            .collect();
        for (question_number, option_index) in self.state().counted_option_by_nullifier.values() {
            totals[*question_number as usize - 1][*option_index as usize] += 1;
        }
        totals
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("no holder of the lock panics")
    }

    fn receive(&self, ballot: &[u8]) -> Result<Submission, ServerUnreachable> {
        let mut state = self.state();
        if state.is_unreachable {
            return Err(ServerUnreachable);
        }
        state.received_ballot_count += 1;
        let submission = self.count(&mut state, ballot);
        if std::mem::take(&mut state.loses_next_reply) {
            return Err(ServerUnreachable);
        }
        Ok(submission)
    }

    fn count(&self, state: &mut State, ballot: &[u8]) -> Submission {
        let Ok(ballot) = Ballot::from_bytes(ballot) else {
            return Submission::Refused(Refusal::Invalid);
        };
        if ballot.round_id != self.round.id() {
            return Submission::Refused(Refusal::UnknownRound);
        }
        if state.now_seconds >= self.round.setup().end_time {
            return Submission::Refused(Refusal::RoundEnded);
        }
        let Ok(nullifier) = ballot.check(&self.round, &self.verifying_key) else {
            return Submission::Refused(Refusal::Invalid);
        };
        let nullifier = nullifier.to_repr();
        if state.counted_option_by_nullifier.contains_key(&nullifier) {
            return Submission::Refused(Refusal::NullifierUsed);
        }
        let answer = (ballot.fields.question_number, ballot.fields.option_index);
        state.counted_option_by_nullifier.insert(nullifier, answer);
        Submission::Counted
    }
}

impl VotingServer for StandInServer {
    async fn voter_list(&self, round_id: pallas::Base) -> Result<Vec<String>, ServerUnreachable> {
        let mut state = self.state();
        if state.is_unreachable || round_id != self.round.id() {
            return Err(ServerUnreachable);
        }
        state.voter_list_request_count += 1;
        Ok(self.voter_list.clone())
    }

    async fn submit_ballot(&self, ballot: &[u8]) -> Result<Submission, ServerUnreachable> {
        self.receive(ballot)
    }

    async fn is_counted(
        &self,
        round_id: pallas::Base,
        nullifier: pallas::Base,
    ) -> Result<bool, ServerUnreachable> {
        let state = self.state();
        if state.is_unreachable {
            return Err(ServerUnreachable);
        }
        let is_this_round = round_id == self.round.id();
        Ok(is_this_round
            && state
                .counted_option_by_nullifier
                .contains_key(&nullifier.to_repr()))
    }
}

impl fmt::Debug for StandInServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StandInServer")
    }
}
