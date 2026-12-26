//! A whole round, start to finish: a registry, a round, three wallets and a voting server.
//!
//!     cargo run --example run_a_poll --features stand-in-server

use std::{
    future::Future,
    sync::Arc,
    task::{self, Context, Wake},
    thread,
};
use zns_voting::backend::spend_auth_randomizer;

use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zns_voting::backend::orchard::keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey};
use zns_voting::{
    poll::{Question, Round, RoundSetup, VoteOption},
    round_driver::{RoundDriver, RoundQuiescence, RunControl},
    round_executor::{RoundBinding, RoundExecutor, RoundHostContext},
    round_plan::{BallotIntent, Decision},
    stand_in_server::StandInServer,
    storage::VotingDb,
    voter_list::{Network, RegistrySnapshot, VoterTree},
    NameVoteProvingKey,
};

const NOW: u64 = 1_700_000_000;

struct Wallet {
    owner: &'static str,
    spending_key: SpendingKey,
}

impl Wallet {
    fn new(owner: &'static str, seed: u8) -> Self {
        let spending_key = SpendingKey::from_bytes([seed; 32]).unwrap();
        Self {
            owner,
            spending_key,
        }
    }

    fn viewing_key(&self) -> FullViewingKey {
        (&self.spending_key).into()
    }

    fn address(&self) -> String {
        let address = self.viewing_key().address_at(0u32, Scope::External);
        let orchard_part = Uitem::Data(Receiver::Orchard(address.to_raw_address_bytes()));
        unified::Address::try_from_items(Revision::R0, vec![orchard_part])
            .unwrap()
            .encode(&Network::Main)
    }

    /// The wallet's own signer, or its hardware device: the spending key behind the vote's mask.
    fn sign(&self, request: &zns_voting::vote::SigningRequest) -> [u8; 64] {
        let signing_key = SpendAuthorizingKey::from(&self.spending_key)
            .randomize(&spend_auth_randomizer(&request.randomizer));
        (&signing_key.sign(UnwrapErr(SysRng), &request.message)).into()
    }
}

fn main() {
    let alice = Wallet::new("Alice", 1);
    let bob = Wallet::new("Bob", 2);
    let carol = Wallet::new("Carol", 3);

    // The round's creator takes the registry as it stood at the snapshot block.
    let registry = vec![
        ("alice".to_string(), alice.address()),
        ("alice2".to_string(), alice.address()),
        ("bob".to_string(), bob.address()),
        ("carol".to_string(), carol.address()),
    ];
    let snapshot = RegistrySnapshot::new(Network::Main, registry.clone()).unwrap();
    let voter_list_root = VoterTree::new(&snapshot).unwrap().root();

    let option = |label| VoteOption::new(label, "").unwrap();
    let round = Round::new(
        RoundSetup {
            chain_id: "zns-vote-example".into(),
            creation_height: 1,
            snapshot_height: 3_250_000,
            snapshot_block_hash: [0xab; 32],
            voter_list_root,
            end_time: NOW + 86_400,
            title: "Example round".into(),
            description: String::new(),
            discussion_url: String::new(),
        },
        vec![
            Question::new(
                "Fund project X?",
                "",
                "",
                vec![option("Support"), option("Oppose")],
            )
            .unwrap(),
            Question::new(
                "Pick a logo",
                "",
                "",
                vec![option("A"), option("B"), option("C")],
            )
            .unwrap(),
        ],
    )
    .unwrap();
    println!(
        "Round {:?} with {} names on its list",
        round.setup().title,
        registry.len()
    );

    let server = StandInServer::new(round.clone(), registry);
    server.set_time(NOW);
    let server = Arc::new(server);
    let proving_key = Arc::new(NameVoteProvingKey::build());

    let ballots = [
        (&alice, [Decision::Choice(0), Decision::Choice(2)]),
        (&bob, [Decision::Choice(1), Decision::Skipped]),
        (&carol, [Decision::Choice(0), Decision::Choice(2)]),
    ];
    for (wallet, decisions) in ballots {
        let database_file = std::env::temp_dir().join(format!(
            "zns-voting-example-{}-{}.sqlite",
            std::process::id(),
            wallet.owner
        ));
        let open_wallet_app = || {
            let binding = RoundBinding {
                account_id: wallet.owner.into(),
                network: Network::Main,
                round: round.clone(),
                viewing_key: wallet.viewing_key(),
            };
            let database = Arc::new(VotingDb::open(&database_file).unwrap());
            RoundExecutor::new(database, server.clone(), binding, proving_key.clone()).unwrap()
        };

        let app = open_wallet_app();
        let intents: Vec<_> = (1..)
            .zip(decisions)
            .map(|(question_number, decision)| BallotIntent {
                question_number,
                decision,
            })
            .collect();
        app.set_ballot_intents(&intents).unwrap();
        let stopped = run(&app);
        println!(
            "{}: {:?}, as {:?}",
            wallet.owner,
            stopped,
            app.plan().unwrap().owned_names
        );

        // The app is killed here. Everything it knew is in its database file.
        drop(app);
        let app = open_wallet_app();

        // The wallet signs outside the SDK. The spending key never goes in.
        for batch in app.signing_requests().unwrap() {
            let signatures: Vec<_> = batch
                .requests
                .iter()
                .map(|request| wallet.sign(request))
                .collect();
            app.provide_signatures(batch.batch_id, &signatures).unwrap();
        }
        println!("{}: {:?}", wallet.owner, run(&app));
        drop(app);
        let _ = std::fs::remove_file(&database_file);
    }

    let totals = server.totals();
    for (question, totals) in round.questions().iter().zip(&totals) {
        println!("{}", question.title());
        for (option, total) in question.options().iter().zip(totals) {
            println!("  {:8} {total}", option.label());
        }
    }
    assert_eq!(totals, [vec![3, 1], vec![0, 0, 3]]);
}

fn run(app: &RoundExecutor<Arc<StandInServer>>) -> RoundQuiescence {
    let host = || RoundHostContext { now_seconds: NOW };
    block_on(RoundDriver::new(app).run(&host, &RunControl::default(), &|_| {})).quiescence
}

fn block_on<F: Future>(future: F) -> F::Output {
    struct ThreadWaker(thread::Thread);
    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Arc::new(ThreadWaker(thread::current())).into();
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            task::Poll::Ready(output) => return output,
            task::Poll::Pending => thread::park(),
        }
    }
}
