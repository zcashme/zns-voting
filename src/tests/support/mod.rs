#![allow(dead_code)]

use crate::backend::spend_auth_randomizer;
use std::{
    future::Future,
    sync::{Arc, OnceLock},
    task::{self, Context, Wake},
    thread,
};

use crate::backend::orchard::{
    keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
    Address,
};
use crate::{
    poll::{Question, Round, RoundSetup, VoteOption},
    vote::SigningRequest,
    voter_list::{Network, RegistrySnapshot, VoterTree},
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zns_voting_circuit::name_vote::{NameVoteProvingKey, NameVoteVerifyingKey};

pub fn proving_key() -> &'static NameVoteProvingKey {
    static KEY: OnceLock<NameVoteProvingKey> = OnceLock::new();
    KEY.get_or_init(NameVoteProvingKey::build)
}

pub fn verifying_key() -> &'static NameVoteVerifyingKey {
    static KEY: OnceLock<NameVoteVerifyingKey> = OnceLock::new();
    KEY.get_or_init(NameVoteVerifyingKey::build)
}

pub fn system_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// A wallet whose keys come from one byte, so every test gets the same ones.
pub struct Wallet {
    spending_key: SpendingKey,
}

impl Wallet {
    pub fn new(seed: u8) -> Self {
        let spending_key = SpendingKey::from_bytes([seed; 32]).unwrap();
        Self { spending_key }
    }

    /// The name it votes with in tests of whole rounds: `alice` for Alice, or else `bob`.
    pub fn voter_name(&self) -> &'static str {
        if self.viewing_key() == alice().viewing_key() {
            "alice"
        } else {
            "bob"
        }
    }

    pub fn spending_key(&self) -> &SpendingKey {
        &self.spending_key
    }

    pub fn viewing_key(&self) -> FullViewingKey {
        (&self.spending_key).into()
    }

    pub fn address(&self, index: u32) -> Address {
        self.viewing_key().address_at(index, Scope::External)
    }

    pub fn change_address(&self) -> Address {
        self.viewing_key().address_at(0u32, Scope::Internal)
    }

    /// What a wallet, or its hardware device, does with a signing request.
    pub fn sign(&self, request: &SigningRequest) -> [u8; 64] {
        let signing_key = SpendAuthorizingKey::from(&self.spending_key)
            .randomize(&spend_auth_randomizer(&request.randomizer));
        (&signing_key.sign(system_rng(), &request.message)).into()
    }

    pub fn sign_all(&self, requests: &[SigningRequest]) -> Vec<[u8; 64]> {
        requests.iter().map(|request| self.sign(request)).collect()
    }
}

pub fn unified_address(network: Network, receivers: Vec<Receiver>) -> String {
    let items = receivers.into_iter().map(Uitem::Data).collect();
    unified::Address::try_from_items(Revision::R0, items)
        .unwrap()
        .encode(&network)
}

/// A mainnet unified address with only this Orchard address in it.
pub fn orchard_unified_address(address: &Address) -> String {
    let orchard_part = Receiver::Orchard(address.to_raw_address_bytes());
    unified_address(Network::Main, vec![orchard_part])
}

/// Runs a future to its end on this thread. The SDK needs no runtime of its own.
pub fn block_on<F: Future>(future: F) -> F::Output {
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

pub fn alice() -> Wallet {
    Wallet::new(1)
}

pub fn bob() -> Wallet {
    Wallet::new(2)
}

pub fn voter_tree(registrations: &[(&str, Address)]) -> VoterTree {
    let registrations = registrations
        .iter()
        .map(|(name, address)| (name.to_string(), orchard_unified_address(address)));
    let snapshot = RegistrySnapshot::new(Network::Main, registrations).unwrap();
    VoterTree::new(&snapshot).unwrap()
}

/// Alice has `alice` and `alice2` at one address and `carol` at a change address. Bob has `bob`.
pub fn example_registrations() -> Vec<(&'static str, Address)> {
    let others = Wallet::new(3);
    vec![
        ("alice", alice().address(7)),
        ("alice2", alice().address(7)),
        ("bob", bob().address(0)),
        ("carol", alice().change_address()),
        ("dave", others.address(0)),
        ("erin", others.address(1)),
    ]
}

pub fn example_voter_tree() -> VoterTree {
    voter_tree(&example_registrations())
}

pub fn example_round(voter_tree: &VoterTree) -> Round {
    let setup = RoundSetup {
        chain_id: "zns-vote-1".into(),
        creation_height: 1_200,
        snapshot_height: 3_250_000,
        snapshot_block_hash: [0xab; 32],
        voter_list_root: voter_tree.root(),
        end_time: 1_800_000_000,
        title: "December vote".into(),
        description: String::new(),
        discussion_url: String::new(),
    };
    let question = |title: &str, labels: &[&str]| {
        let options = labels
            .iter()
            .map(|label| VoteOption::new(label, "").unwrap());
        Question::new(title, "", "", options.collect()).unwrap()
    };
    let questions = vec![
        question("Fund project X?", &["Support", "Oppose"]),
        question("Adopt the proposal?", &["Support", "Oppose", "Abstain"]),
        question("Pick a logo", &["A", "B", "C", "D"]),
    ];
    Round::new(setup, questions).unwrap()
}

pub mod rounds;
