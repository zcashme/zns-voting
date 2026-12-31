#![allow(dead_code)]

use std::{
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
    },
    task::{Context, Poll, Wake, Waker},
    thread::{self, Thread},
};

use ed25519_dalek::{Signer, SigningKey};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zns_voting::{
    backend::{
        orchard::{
            keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
            Address,
        },
        spend_auth_randomizer,
    },
    poll::{Question, Round, RoundSetup, VoteOption},
    round_auth::round_message_to_sign,
    round_driver::RoundQuiescence,
    round_executor::{RoundBinding, RoundExecutor},
    round_plan::{BallotIntent, Decision},
    stand_in_server::StandInServer,
    storage::VotingDb,
    vote::SigningRequest,
    voter_list::{Network, VoterTree},
    NameVoteProvingKey,
};

const NOW: u64 = 1_700_000_000;

pub type App = RoundExecutor<Arc<StandInServer>>;

pub fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

pub fn proving_key() -> Arc<NameVoteProvingKey> {
    static KEY: OnceLock<Arc<NameVoteProvingKey>> = OnceLock::new();
    KEY.get_or_init(|| Arc::new(NameVoteProvingKey::build()))
        .clone()
}

pub fn organiser() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

pub struct Wallet(SpendingKey);

pub fn alice() -> Wallet {
    Wallet::new(1)
}

pub fn bob() -> Wallet {
    Wallet::new(2)
}

pub fn mallory() -> Wallet {
    Wallet::new(9)
}

impl Wallet {
    fn new(seed: u8) -> Self {
        Self(SpendingKey::from_bytes([seed; 32]).unwrap())
    }

    pub fn viewing_key(&self) -> FullViewingKey {
        (&self.0).into()
    }

    pub fn address(&self) -> Address {
        self.viewing_key().address_at(0u32, Scope::External)
    }

    fn change_address(&self) -> Address {
        self.viewing_key().address_at(0u32, Scope::Internal)
    }

    pub fn sign(&self, request: &SigningRequest) -> [u8; 64] {
        let key = SpendAuthorizingKey::from(&self.0)
            .randomize(&spend_auth_randomizer(&request.randomizer));
        (&key.sign(rng(), &request.message)).into()
    }
}

pub fn voter_tree(addresses: &[Address]) -> VoterTree {
    VoterTree::new(Network::Main, unified_addresses(addresses)).unwrap()
}

fn unified_addresses(addresses: &[Address]) -> Vec<String> {
    let encode = |address: &Address| {
        let receiver = Receiver::Orchard(address.to_raw_address_bytes());
        unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(receiver)])
            .unwrap()
            .encode(&Network::Main)
    };
    addresses.iter().map(encode).collect()
}

pub struct Election {
    pub tree: VoterTree,
    pub round: Round,
    pub server: Arc<StandInServer>,
}

impl Election {
    pub fn new() -> Self {
        Self::created_at(1_200)
    }

    pub fn created_at(creation_height: u64) -> Self {
        let addresses = [
            alice().address(),
            alice().address(),
            bob().address(),
            alice().change_address(),
        ];
        let tree = voter_tree(&addresses);
        let question = |title: &str, labels: &[&str]| {
            let options = labels.iter().map(|label| VoteOption::new(label, ""));
            Question::new(title, "", "", options.map(Result::unwrap).collect()).unwrap()
        };
        let setup = RoundSetup {
            chain_id: "zns-vote-1".into(),
            creation_height,
            snapshot_height: 3_250_000,
            snapshot_block_hash: [0xab; 32],
            voter_list_root: tree.root(),
            end_time: NOW + 1,
            title: "December vote".into(),
            description: String::new(),
            discussion_url: String::new(),
        };
        let questions = vec![
            question("Fund project X?", &["Support", "Oppose"]),
            question("Adopt the proposal?", &["Support", "Oppose", "Abstain"]),
            question("Pick a logo", &["A", "B", "C", "D"]),
        ];
        let round = Round::new(setup, questions).unwrap();
        let server = StandInServer::new(round.clone(), unified_addresses(&addresses));
        server.set_time(NOW);
        Self {
            tree,
            round,
            server: Arc::new(server),
        }
    }

    pub fn binding(&self, wallet: &Wallet) -> RoundBinding {
        let ea_pk = self.server.ea_pk();
        let message = round_message_to_sign(&self.round, &ea_pk);
        RoundBinding {
            account_id: "account".into(),
            network: Network::Main,
            round: self.round.clone(),
            ea_pk,
            viewing_key: wallet.viewing_key(),
            signature: organiser().sign(&message).to_bytes(),
            trusted_keys: vec![organiser().verifying_key().to_bytes()],
        }
    }

    pub fn open_app(&self, wallet: &Wallet, database: VotingDb) -> App {
        RoundExecutor::new(
            Arc::new(database),
            self.server.clone(),
            self.binding(wallet),
            proving_key(),
        )
        .unwrap()
    }

    pub fn new_app(&self, wallet: &Wallet) -> App {
        self.open_app(wallet, VotingDb::open_in_memory().unwrap())
    }
}

pub fn answer(app: &App, answers: [Option<u32>; 3]) {
    let intents = (1..).zip(answers).map(|(question_number, answer)| {
        let decision = answer.map_or(Decision::Skipped, Decision::Choice);
        BallotIntent {
            question_number,
            decision,
        }
    });
    app.set_ballot_intents(&intents.collect::<Vec<_>>())
        .unwrap();
}

pub fn run(app: &App) -> RoundQuiescence {
    block_on(app.run(|| NOW, &AtomicBool::new(false), |_| {}))
}

pub fn run_one_step(app: &App) -> RoundQuiescence {
    let cancel = AtomicBool::new(false);
    block_on(app.run(|| NOW, &cancel, |_| cancel.store(true, Ordering::SeqCst)))
}

pub fn sign(app: &App, wallet: &Wallet) {
    let requests = app.signing_requests().unwrap();
    let signatures = requests
        .iter()
        .map(|waiting| (waiting.ballot_id, wallet.sign(&waiting.request)));
    app.provide_signatures(&signatures.collect::<Vec<_>>())
        .unwrap();
}

pub fn vote(app: &App, wallet: &Wallet, answers: [Option<u32>; 3]) -> RoundQuiescence {
    answer(app, answers);
    assert!(matches!(run(app), RoundQuiescence::NeedsSignatures { .. }));
    sign(app, wallet);
    run(app)
}

pub fn block_on<F: Future>(future: F) -> F::Output {
    struct ThreadWaker(Thread);
    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}
