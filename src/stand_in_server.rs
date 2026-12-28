//! A voting server that runs in memory, for tests and examples. It does what a chain must do
//! with a batch: check it, refuse it after the round's end, refuse used nullifiers, count.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex, MutexGuard},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::backend::{
    orchard::keys::{FullViewingKey, Scope, SpendingKey},
    pasta_curves::{group::ff::PrimeField, pallas},
};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zns_voter_list::{Network, RegistrySnapshot, VoterTree};
use zns_voting_circuit::{
    ballot::BallotBatch,
    name_vote::NameVoteVerifyingKey,
    poll::{Question, Round, RoundSetup, VoteOption},
};

use crate::voting_server::{Refusal, ServerUnreachable, Submission, VotingServer};

pub struct StandInServer {
    round: Round,
    voter_list: Vec<(String, String)>,
    verifying_key: NameVoteVerifyingKey,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    now_seconds: u64,
    is_unreachable: bool,
    loses_next_reply: bool,
    counted_option_by_nullifier: HashMap<[u8; 32], (u32, u32)>,
    received_batch_count: usize,
    voter_list_request_count: usize,
}

impl StandInServer {
    /// A mainnet round that ends in a day and asks "Fund project X?", Support or Oppose. Its
    /// voter list has `name` at the key's address, and three made-up names.
    ///
    /// # Panics
    ///
    /// If `name` is not a valid name, or is `voter1`, `voter2` or `voter3`.
    pub fn with_name(name: &str, spending_key: &SpendingKey) -> Arc<Self> {
        let mut voter_list = vec![(name.to_string(), unified_address(spending_key))];
        for number in 1..=3 {
            let made_up_key = Option::from(SpendingKey::from_bytes([200 + number; 32]))
                .expect("these bytes are a key");
            voter_list.push((format!("voter{number}"), unified_address(&made_up_key)));
        }
        let snapshot = RegistrySnapshot::new(Network::Main, voter_list.clone())
            .expect("the name is valid and not made up");
        let voter_tree = VoterTree::new(&snapshot).expect("four names fit");
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now_seconds = now.expect("the clock is past 1970").as_secs();
        let round = fund_project_x(voter_tree.root(), now_seconds + 24 * 60 * 60);
        Arc::new(Self::new(round, voter_list))
    }

    pub fn round(&self) -> &Round {
        &self.round
    }

    /// How many votes the option has.
    ///
    /// # Panics
    ///
    /// If the round has no such question or option.
    pub fn vote_count(&self, question_title: &str, option_label: &str) -> u64 {
        let answers = self.round.answers().choose(question_title, option_label);
        let answers = answers.expect("the round has this question and option");
        let (question_number, option_index) = answers.choices().next().expect("one was chosen");
        self.totals()[question_number as usize - 1][option_index as usize]
    }

    pub fn new(round: Round, voter_list: Vec<(String, String)>) -> Self {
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

    /// The next batch is handled, but its sender never hears back.
    pub fn lose_next_reply(&self) {
        self.state().loses_next_reply = true;
    }

    pub fn received_batch_count(&self) -> usize {
        self.state().received_batch_count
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

    fn receive(&self, batch: &[u8]) -> Result<Submission, ServerUnreachable> {
        let mut state = self.state();
        if state.is_unreachable {
            return Err(ServerUnreachable);
        }
        state.received_batch_count += 1;
        let submission = self.count(&mut state, batch);
        if std::mem::take(&mut state.loses_next_reply) {
            return Err(ServerUnreachable);
        }
        Ok(submission)
    }

    fn count(&self, state: &mut State, batch: &[u8]) -> Submission {
        let Ok(batch) = BallotBatch::from_bytes(batch) else {
            return Submission::Refused(Refusal::Invalid);
        };
        if batch.round_id() != self.round.id() {
            return Submission::Refused(Refusal::UnknownRound);
        }
        if state.now_seconds >= self.round.setup().end_time {
            return Submission::Refused(Refusal::RoundEnded);
        }
        let Ok(nullifiers) = batch.check(&self.round, &self.verifying_key) else {
            return Submission::Refused(Refusal::Invalid);
        };
        let nullifiers: Vec<_> = nullifiers
            .iter()
            .map(|nullifier| nullifier.to_repr())
            .collect();
        let is_used = |nullifier| state.counted_option_by_nullifier.contains_key(nullifier);
        if nullifiers.iter().any(is_used) {
            return Submission::Refused(Refusal::NullifierUsed);
        }
        for (nullifier, vote) in nullifiers.into_iter().zip(batch.votes()) {
            let answer = (vote.fields.question_number, vote.fields.option_index);
            state.counted_option_by_nullifier.insert(nullifier, answer);
        }
        Submission::Counted
    }
}

fn unified_address(spending_key: &SpendingKey) -> String {
    let address = FullViewingKey::from(spending_key).address_at(0u32, Scope::External);
    let orchard_part = Uitem::Data(Receiver::Orchard(address.to_raw_address_bytes()));
    unified::Address::try_from_items(Revision::R0, vec![orchard_part])
        .expect("one Orchard receiver is a valid address")
        .encode(&Network::Main)
}

fn fund_project_x(voter_list_root: pallas::Base, end_time: u64) -> Round {
    let setup = RoundSetup {
        chain_id: "stand-in".into(),
        creation_height: 1,
        snapshot_height: 1,
        snapshot_block_hash: [0; 32],
        voter_list_root,
        end_time,
        title: "Example round".into(),
        description: String::new(),
        discussion_url: String::new(),
    };
    let options = ["Support", "Oppose"].map(|label| VoteOption::new(label, "").expect("a label"));
    let question = Question::new("Fund project X?", "", "", options.to_vec());
    Round::new(setup, vec![question.expect("two options")]).expect("one question")
}

impl VotingServer for StandInServer {
    async fn voter_list(
        &self,
        round_id: pallas::Base,
    ) -> Result<Vec<(String, String)>, ServerUnreachable> {
        let mut state = self.state();
        if state.is_unreachable || round_id != self.round.id() {
            return Err(ServerUnreachable);
        }
        state.voter_list_request_count += 1;
        Ok(self.voter_list.clone())
    }

    async fn submit_batch(&self, batch: &[u8]) -> Result<Submission, ServerUnreachable> {
        self.receive(batch)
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
