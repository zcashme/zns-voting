#![allow(dead_code)]

use std::{
    future::Future,
    sync::{Arc, OnceLock},
    task::{self, Context, Wake},
    thread,
};
use zns_voting::backend::spend_auth_randomizer;

use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zns_voting::backend::orchard::{
    keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
    Address,
};
use zns_voting::backend::pasta_curves::{
    group::{Curve, Group, GroupEncoding},
    pallas,
};
use zns_voting::{
    elgamal::{self, Ciphertext, EaPk},
    poll::{Question, Round, RoundSetup, VoteOption, MAX_OPTIONS},
    vote::SigningRequest,
    voter_list::{Network, VoterTree},
    NameVoteProvingKey, NameVoteVerifyingKey,
};

pub fn proving_key() -> &'static NameVoteProvingKey {
    static KEY: OnceLock<NameVoteProvingKey> = OnceLock::new();
    KEY.get_or_init(NameVoteProvingKey::build)
}

pub fn verifying_key() -> &'static NameVoteVerifyingKey {
    static KEY: OnceLock<NameVoteVerifyingKey> = OnceLock::new();
    KEY.get_or_init(NameVoteVerifyingKey::build)
}

/// The secret behind [`ea_pk`], for tests with no server. A real round has no one who knows it.
pub const EA_SK: u64 = 13;

pub fn ea_pk() -> EaPk {
    let point = pallas::Point::from(elgamal::generator()) * pallas::Scalar::from(EA_SK);
    EaPk::from_bytes(point.to_affine().to_bytes()).unwrap()
}

/// The option the ciphertexts are a vote for, opened with [`EA_SK`]. Nothing if for none.
pub fn decrypted_option(ciphertexts: &[Ciphertext; MAX_OPTIONS]) -> Option<u32> {
    let generator = pallas::Point::from(elgamal::generator());
    let mut options = Vec::new();
    for (index, ciphertext) in ciphertexts.iter().enumerate() {
        let opened = ciphertext.c2() - ciphertext.c1() * pallas::Scalar::from(EA_SK);
        assert!(opened == generator || opened == pallas::Point::identity());
        if opened == generator {
            options.push(index as u32);
        }
    }
    assert!(options.len() <= 1, "a vote for {options:?}");
    options.first().copied()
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

pub fn voter_tree(addresses: &[Address]) -> VoterTree {
    VoterTree::new(Network::Main, addresses.iter().map(orchard_unified_address)).unwrap()
}

/// The entries of the example list, each called after the name it stands for.
pub const ALICE: u32 = 0;
pub const ALICE2: u32 = 1;
pub const BOB: u32 = 2;
pub const CAROL: u32 = 3;
pub const DAVE: u32 = 4;
pub const ERIN: u32 = 5;
pub const NOT_ON_THE_LIST: u32 = 6;

/// Alice has `ALICE` and `ALICE2` at one address and `CAROL` at a change address. Bob has `BOB`.
pub fn example_addresses() -> Vec<Address> {
    let others = Wallet::new(3);
    vec![
        alice().address(7),
        alice().address(7),
        bob().address(0),
        alice().change_address(),
        others.address(0),
        others.address(1),
    ]
}

pub fn example_voter_tree() -> VoterTree {
    voter_tree(&example_addresses())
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
