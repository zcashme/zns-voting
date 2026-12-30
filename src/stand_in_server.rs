use std::{
    collections::HashSet,
    fmt,
    sync::{Mutex, MutexGuard},
};

use crate::backend::pasta_curves::{
    group::{
        ff::{Field, PrimeField},
        Curve, Group, GroupEncoding,
    },
    pallas,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zns_voting_circuit::{
    ballot::Ballot,
    elgamal::{self, Ciphertext, EaPk},
    name_vote::NameVoteVerifyingKey,
    poll::Round,
};

use crate::voting_server::{Refusal, ServerUnreachable, Submission, VotingServer};

pub struct StandInServer {
    round: Round,
    voter_list: Vec<String>,
    verifying_key: NameVoteVerifyingKey,
    ea_sk: pallas::Scalar,
    ea_pk: EaPk,
    state: Mutex<State>,
}

#[derive(Clone, Copy, Default)]
struct EncryptedTotal {
    c1: pallas::Point,
    c2: pallas::Point,
}

impl EncryptedTotal {
    fn add(&mut self, ciphertext: &Ciphertext) {
        self.c1 += ciphertext.c1();
        self.c2 += ciphertext.c2();
    }

    fn open(&self, ea_sk: &pallas::Scalar, ballot_count: u64) -> u64 {
        let votes_times_generator = self.c2 - self.c1 * ea_sk;
        let generator = pallas::Point::from(elgamal::generator());
        let mut multiple = pallas::Point::identity();
        for votes in 0..=ballot_count {
            if multiple == votes_times_generator {
                return votes;
            }
            multiple += generator;
        }
        panic!("every counted ciphertext was proven to encrypt 0 or 1");
    }
}

#[derive(Default)]
struct State {
    now_seconds: u64,
    is_unreachable: bool,
    loses_next_reply: bool,
    counted_nullifiers: HashSet<[u8; 32]>,
    totals: Vec<Vec<EncryptedTotal>>,
    received_ballot_count: usize,
    counted_ballot_count: u64,
    voter_list_request_count: usize,
}

impl StandInServer {
    pub fn new(round: Round, voter_list: Vec<String>) -> Self {
        let (ea_sk, ea_pk) = loop {
            let ea_sk = pallas::Scalar::random(&mut UnwrapErr(SysRng));
            let point = pallas::Point::from(elgamal::generator()) * ea_sk;
            if let Ok(ea_pk) = EaPk::from_bytes(point.to_affine().to_bytes()) {
                break (ea_sk, ea_pk);
            }
        };
        let totals = round.questions().iter();
        let totals =
            totals.map(|question| vec![EncryptedTotal::default(); question.options().len()]);
        let state = State {
            totals: totals.collect(),
            ..State::default()
        };
        Self {
            round,
            voter_list,
            verifying_key: NameVoteVerifyingKey::build(),
            ea_sk,
            ea_pk,
            state: Mutex::new(state),
        }
    }

    pub fn ea_pk(&self) -> EaPk {
        self.ea_pk
    }

    pub fn set_time(&self, now_seconds: u64) {
        self.state().now_seconds = now_seconds;
    }

    pub fn set_unreachable(&self, is_unreachable: bool) {
        self.state().is_unreachable = is_unreachable;
    }

    pub fn lose_next_reply(&self) {
        self.state().loses_next_reply = true;
    }

    pub fn received_ballot_count(&self) -> usize {
        self.state().received_ballot_count
    }

    pub fn voter_list_request_count(&self) -> usize {
        self.state().voter_list_request_count
    }

    pub fn totals(&self) -> Vec<Vec<u64>> {
        let state = self.state();
        let open = |total: &EncryptedTotal| total.open(&self.ea_sk, state.counted_ballot_count);
        let totals = state.totals.iter();
        totals
            .map(|options| options.iter().map(open).collect())
            .collect()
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
        let Ok(nullifiers) = ballot.check(&self.round, &self.ea_pk, &self.verifying_key) else {
            return Submission::Refused(Refusal::Invalid);
        };
        let nullifiers: Vec<[u8; 32]> = nullifiers.iter().map(PrimeField::to_repr).collect();
        let is_used = |nullifier: &[u8; 32]| state.counted_nullifiers.contains(nullifier);
        if nullifiers.iter().any(is_used) {
            return Submission::Refused(Refusal::NullifierUsed);
        }
        state.counted_nullifiers.extend(nullifiers);
        state.counted_ballot_count += 1;
        for (totals, vote) in state.totals.iter_mut().zip(&ballot.votes) {
            for (total, ciphertext) in totals.iter_mut().zip(&vote.ciphertexts) {
                total.add(ciphertext);
            }
        }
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
        Ok(is_this_round && state.counted_nullifiers.contains(&nullifier.to_repr()))
    }
}

impl fmt::Debug for StandInServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StandInServer")
    }
}
