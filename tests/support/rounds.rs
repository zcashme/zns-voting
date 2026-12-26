use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use zns_voting::{
    poll::Round,
    round_driver::{RoundDrivePolicy, RoundDriver, RoundQuiescence, RoundRunReport, RunControl},
    round_executor::{RoundBinding, RoundExecutor, RoundHostContext},
    round_plan::{BallotIntent, Decision},
    stand_in_server::StandInServer,
    storage::VotingDb,
    voter_list::Network,
};

use super::*;

/// Before the example round ends.
pub const DURING_THE_ROUND: u64 = 1_700_000_000;
/// The example round's end time.
pub const AT_THE_END: u64 = 1_800_000_000;

pub type Executor = RoundExecutor<Arc<StandInServer>>;

pub fn unified_registrations(
    registrations: &[(&str, zns_voting::backend::orchard::Address)],
) -> Vec<(String, String)> {
    let unified = |(name, address): &(&str, zns_voting::backend::orchard::Address)| {
        (name.to_string(), orchard_unified_address(address))
    };
    registrations.iter().map(unified).collect()
}

/// The example round and a server that holds its voter list.
pub struct Poll {
    pub round: Round,
    pub server: Arc<StandInServer>,
}

impl Poll {
    pub fn new() -> Self {
        let round = example_round(&example_voter_tree());
        Self::with_voter_list(round, &example_registrations())
    }

    /// A server whose voter list may not be the one the round was made for.
    pub fn with_voter_list(
        round: Round,
        registrations: &[(&str, zns_voting::backend::orchard::Address)],
    ) -> Self {
        let server = StandInServer::new(round.clone(), unified_registrations(registrations));
        server.set_time(DURING_THE_ROUND);
        Self {
            round,
            server: Arc::new(server),
        }
    }

    pub fn executor(&self, database: Arc<VotingDb>, account_id: &str, wallet: &Wallet) -> Executor {
        let binding = RoundBinding {
            account_id: account_id.into(),
            network: Network::Main,
            round: self.round.clone(),
            viewing_key: wallet.viewing_key(),
        };
        RoundExecutor::new(
            database,
            Arc::clone(&self.server),
            binding,
            shared_proving_key(),
        )
        .unwrap()
    }

    /// An executor with saved state that lasts only as long as it does.
    pub fn fresh_executor(&self, wallet: &Wallet) -> Executor {
        let database = Arc::new(VotingDb::open_in_memory().unwrap());
        self.executor(database, "account", wallet)
    }
}

pub fn shared_proving_key() -> Arc<zns_voting::NameVoteProvingKey> {
    static KEY: OnceLock<Arc<zns_voting::NameVoteProvingKey>> = OnceLock::new();
    Arc::clone(KEY.get_or_init(|| Arc::new(zns_voting::NameVoteProvingKey::build())))
}

pub fn choices(decisions: &[(u32, u32)]) -> Vec<BallotIntent> {
    let intent = |(question_number, option_index): &(u32, u32)| BallotIntent {
        question_number: *question_number,
        decision: Decision::Choice(*option_index),
    };
    decisions.iter().map(intent).collect()
}

pub fn skips(question_numbers: &[u32]) -> Vec<BallotIntent> {
    let intent = |question_number: &u32| BallotIntent {
        question_number: *question_number,
        decision: Decision::Skipped,
    };
    question_numbers.iter().map(intent).collect()
}

pub fn run_at(executor: &Executor, now_seconds: u64, policy: RoundDrivePolicy) -> RoundRunReport {
    let host = move || RoundHostContext { now_seconds };
    let driver = RoundDriver::new(executor).with_policy(policy);
    block_on(driver.run(&host, &RunControl::default(), &|_| {}))
}

pub fn run(executor: &Executor) -> RoundRunReport {
    run_at(executor, DURING_THE_ROUND, RoundDrivePolicy::default())
}

/// Signs every batch that waits for signatures, as the wallet's own signer would.
pub fn sign_waiting_batches(executor: &Executor, wallet: &Wallet) {
    for batch in executor.signing_requests().unwrap() {
        let signatures = wallet.sign_all(&batch.requests);
        executor
            .provide_signatures(batch.batch_id, &signatures)
            .unwrap();
    }
}

/// Runs, signing whenever asked, until the run stops for another reason.
pub fn run_and_sign(executor: &Executor, wallet: &Wallet) -> RoundRunReport {
    loop {
        let report = run(executor);
        if !matches!(report.quiescence, RoundQuiescence::NeedsSignatures { .. }) {
            return report;
        }
        sign_waiting_batches(executor, wallet);
    }
}

/// A database file that is removed when the test ends.
pub struct DatabaseFile(PathBuf);

impl DatabaseFile {
    pub fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "zns-voting-test-{}-{}.sqlite",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        );
        Self(std::env::temp_dir().join(name))
    }

    /// Opens the file as a wallet does when it starts.
    pub fn open(&self) -> Arc<VotingDb> {
        Arc::new(VotingDb::open(&self.0).unwrap())
    }
}

impl Drop for DatabaseFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
