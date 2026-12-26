use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zns_voter_list::{Network, RegistrySnapshot, VoterTree};
use zns_voting_circuit::backend::halo2_proofs::{circuit::Value, dev::MockProver};
use zns_voting_circuit::backend::orchard::{
    keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
    Address,
};
use zns_voting_circuit::backend::pasta_curves::{
    group::ff::{Field, FromUniformBytes},
    pallas,
};
pub use zns_voting_circuit::backend::spend_auth_randomizer;
use zns_voting_circuit::{
    hashes::name_to_field,
    name_vote::{NameVoteCircuit, NameVoteWitness, VoterTreePath, CIRCUIT_SIZE_LOG2},
};

use super::requirements::{HiddenValues, PublicValues};

pub fn system_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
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

pub fn random_scalar() -> pallas::Scalar {
    pallas::Scalar::random(&mut system_rng())
}

pub fn labelled_field_element(label: &[u8; 16], message: &[u8]) -> pallas::Base {
    let digest = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(label)
        .hash(message);
    pallas::Base::from_uniform_bytes(digest.as_array())
}

pub fn poll_id(question: &str) -> pallas::Base {
    labelled_field_element(b"ZNS_Name_Vote_Id", question.as_bytes())
}

#[derive(Clone)]
pub struct Person {
    pub viewing_key: FullViewingKey,
    pub signing_key: SpendAuthorizingKey,
    /// The secret number behind `signing_key`.
    pub spend_authorizing_scalar: pallas::Scalar,
}

impl Person {
    pub fn new(seed: u8) -> Self {
        let spending_key = SpendingKey::from_zip32_seed(
            &[seed; 32],
            133,
            zns_voting_circuit::backend::zip32::AccountId::ZERO,
        )
        .unwrap();
        Self {
            viewing_key: (&spending_key).into(),
            signing_key: (&spending_key).into(),
            spend_authorizing_scalar: zns_voting_circuit::backend::spend_authorizing_scalar(
                &spending_key,
            ),
        }
    }

    pub fn address(&self, index: u32) -> Address {
        self.viewing_key.address_at(index, Scope::External)
    }

    pub fn change_address(&self) -> Address {
        self.viewing_key.address_at(0u32, Scope::Internal)
    }
}

pub fn alice() -> Person {
    Person::new(1)
}

pub fn bob() -> Person {
    Person::new(2)
}

pub struct VoterList(VoterTree);

impl VoterList {
    pub fn new(registrations: &[(&str, Address)]) -> Self {
        let registrations = registrations
            .iter()
            .map(|(name, address)| (name.to_string(), orchard_unified_address(address)));
        let snapshot = RegistrySnapshot::new(Network::Main, registrations).unwrap();
        Self(VoterTree::new(&snapshot).unwrap())
    }

    /// In the order the tree puts them: `alice`, `alice2`, `bob`, `carol`, then the others.
    pub fn example() -> Self {
        let others = Person::new(3);
        let other_names: Vec<_> = (0..439).map(|index| format!("name{index:03}")).collect();
        let mut registrations = vec![
            ("alice", alice().address(7)),
            ("alice2", alice().address(7)),
            ("bob", bob().address(0)),
            ("carol", alice().change_address()),
        ];
        let other_addresses = (0..439).map(|index| others.address(index));
        registrations.extend(other_names.iter().map(String::as_str).zip(other_addresses));
        Self::new(&registrations)
    }

    pub fn root(&self) -> pallas::Base {
        self.0.root()
    }

    pub fn path(&self, position: usize) -> VoterTreePath {
        self.0.path(self.0.voters()[position].name()).unwrap()
    }

    pub fn witness(&self, voter: &Person, position: usize) -> NameVoteWitness {
        self.witness_with_randomizer(voter, position, random_scalar())
    }

    pub fn witness_with_randomizer(
        &self,
        voter: &Person,
        position: usize,
        randomizer: pallas::Scalar,
    ) -> NameVoteWitness {
        let listed = &self.0.voters()[position];
        NameVoteWitness::new(
            voter.viewing_key.clone(),
            *listed.address(),
            name_to_field(listed.name()),
            self.path(position),
            randomizer,
        )
        .unwrap()
    }
}

#[derive(Clone, Debug)]
pub struct Vote {
    pub hidden: HiddenValues,
    pub public: PublicValues,
}

impl Vote {
    pub fn new(witness: &NameVoteWitness, poll_id: pallas::Base) -> Self {
        let circuit = NameVoteCircuit::from(witness);
        let [root, poll_id, nullifier, rk_x, rk_y] =
            witness.statement(poll_id).unwrap().public_inputs();
        Self {
            hidden: HiddenValues {
                ak: reveal(circuit.spend_validating_key),
                nk: reveal(circuit.nullifier_deriving_key),
                rivk: reveal(circuit.commit_ivk_randomness),
                alpha: reveal(circuit.randomizer),
                g_d: reveal(circuit.diversified_base),
                pk_d: reveal(circuit.transmission_key),
                name: reveal(circuit.name),
                is_right_child: circuit.is_right_child.map(reveal),
                siblings: circuit.siblings.map(reveal),
            },
            public: PublicValues {
                root,
                poll_id,
                nullifier,
                rk: [rk_x, rk_y],
            },
        }
    }

    pub fn fitting(hidden: HiddenValues, poll_id: pallas::Base) -> Self {
        Self {
            public: PublicValues::fitting(&hidden, poll_id),
            hidden,
        }
    }

    pub fn circuit(&self) -> NameVoteCircuit {
        let hidden = &self.hidden;
        NameVoteCircuit {
            spend_validating_key: Value::known(hidden.ak),
            nullifier_deriving_key: Value::known(hidden.nk),
            commit_ivk_randomness: Value::known(hidden.rivk),
            randomizer: Value::known(hidden.alpha),
            diversified_base: Value::known(hidden.g_d),
            transmission_key: Value::known(hidden.pk_d),
            name: Value::known(hidden.name),
            is_right_child: hidden.is_right_child.map(Value::known),
            siblings: hidden.siblings.map(Value::known),
        }
    }

    pub fn public_inputs(&self) -> [pallas::Base; 5] {
        let PublicValues {
            root,
            poll_id,
            nullifier,
            rk: [rk_x, rk_y],
        } = self.public;
        [root, poll_id, nullifier, rk_x, rk_y]
    }

    pub fn is_accepted(&self) -> bool {
        let public_inputs = vec![self.public_inputs().to_vec()];
        MockProver::run(CIRCUIT_SIZE_LOG2, &self.circuit(), public_inputs)
            .unwrap()
            .verify()
            .is_ok()
    }
}

fn reveal<T>(value: Value<T>) -> T {
    let mut revealed = None;
    value.map(|value| revealed = Some(value));
    revealed.expect("an honest wallet fills in every value")
}
