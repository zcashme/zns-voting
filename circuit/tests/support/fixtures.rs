use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zns_voter_list::{Network, VoterTree};
use zns_voting_circuit::backend::halo2_proofs::{circuit::Value, dev::MockProver};
use zns_voting_circuit::backend::orchard::{
    keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
    Address,
};
use zns_voting_circuit::backend::pasta_curves::{
    group::{
        ff::{Field, FromUniformBytes},
        Curve, Group, GroupEncoding,
    },
    pallas,
};
pub use zns_voting_circuit::backend::spend_auth_randomizer;
use zns_voting_circuit::elgamal::{self, Ciphertext, EaPk};
use zns_voting_circuit::name_vote::{
    HiddenVote, NameVoteCircuit, NameVoteWitness, VoterTreePath, CIRCUIT_SIZE_LOG2,
    PUBLIC_INPUT_COUNT,
};
use zns_voting_circuit::poll::MAX_OPTIONS;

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

/// `[13] G`, the key of the Lean file's check.
pub fn ea_pk() -> EaPk {
    let point = pallas::Point::from(elgamal::generator()) * pallas::Scalar::from(EA_SK);
    EaPk::from_bytes(point.to_affine().to_bytes()).unwrap()
}

/// The secret behind [`ea_pk`]. A real round has no one who knows it.
pub const EA_SK: u64 = 13;

/// What each ciphertext encrypts, opened with the round's secret.
pub fn decrypt(ciphertexts: &[Ciphertext; MAX_OPTIONS]) -> [bool; MAX_OPTIONS] {
    let generator = pallas::Point::from(elgamal::generator());
    ciphertexts.map(|ciphertext| {
        let opened = ciphertext.c2() - ciphertext.c1() * pallas::Scalar::from(EA_SK);
        assert!(opened == generator || opened == pallas::Point::identity());
        opened == generator
    })
}

/// The bits of a vote for this option, or for none.
pub fn bits_of(option_index: Option<u32>) -> [bool; MAX_OPTIONS] {
    core::array::from_fn(|index| option_index == Some(index as u32))
}

/// A vote for this option, or for none.
pub fn hidden_vote(option_index: Option<u32>) -> HiddenVote {
    HiddenVote::new(ea_pk(), option_index, system_rng()).unwrap()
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
    pub fn new(addresses: &[Address]) -> Self {
        let unified_addresses = addresses.iter().map(orchard_unified_address);
        Self(VoterTree::new(Network::Main, unified_addresses).unwrap())
    }

    /// Alice has entries 0 and 1 at one address and 3 at a change address. Bob has entry 2. The
    /// other 439 belong to someone else.
    pub fn example() -> Self {
        let others = Person::new(3);
        let mut addresses = vec![
            alice().address(7),
            alice().address(7),
            bob().address(0),
            alice().change_address(),
        ];
        addresses.extend((0..439).map(|index| others.address(index)));
        Self::new(&addresses)
    }

    pub fn root(&self) -> pallas::Base {
        self.0.root()
    }

    pub fn path(&self, position: usize) -> VoterTreePath {
        self.0.path(position as u32).unwrap()
    }

    pub fn witness(&self, voter: &Person, position: usize) -> NameVoteWitness {
        self.witness_with_randomizer(voter, position, random_scalar())
    }

    /// The entry at `position` votes for option `position % 3`.
    pub fn witness_with_randomizer(
        &self,
        voter: &Person,
        position: usize,
        randomizer: pallas::Scalar,
    ) -> NameVoteWitness {
        let vote = hidden_vote(Some(position as u32 % 3));
        self.witness_of_vote(voter, position, randomizer, vote)
    }

    pub fn witness_of_vote(
        &self,
        voter: &Person,
        position: usize,
        randomizer: pallas::Scalar,
        vote: HiddenVote,
    ) -> NameVoteWitness {
        NameVoteWitness::new(
            voter.viewing_key.clone(),
            self.0.addresses()[position],
            self.path(position),
            randomizer,
            vote,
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
        let public_inputs = witness.statement(poll_id).unwrap().public_inputs();
        let [root, poll_id, nullifier, rk_x, rk_y, ea_pk_x, ea_pk_y] =
            core::array::from_fn(|row| public_inputs[row]);
        Self {
            hidden: HiddenValues {
                ak: reveal(circuit.spend_validating_key),
                nk: reveal(circuit.nullifier_deriving_key),
                rivk: reveal(circuit.commit_ivk_randomness),
                alpha: reveal(circuit.randomizer),
                g_d: reveal(circuit.diversified_base),
                pk_d: reveal(circuit.transmission_key),
                entry_number: reveal(circuit.entry_number),
                is_right_child: circuit.is_right_child.map(reveal),
                siblings: circuit.siblings.map(reveal),
                ea_pk: reveal(circuit.ea_pk),
                bits: circuit.bits.map(reveal),
                randomness: circuit.randomness.map(reveal),
            },
            public: PublicValues {
                root,
                poll_id,
                nullifier,
                rk: [rk_x, rk_y],
                ea_pk: [ea_pk_x, ea_pk_y],
                ciphertexts: core::array::from_fn(|index| {
                    core::array::from_fn(|coordinate| public_inputs[7 + 4 * index + coordinate])
                }),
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
            entry_number: Value::known(hidden.entry_number),
            is_right_child: hidden.is_right_child.map(Value::known),
            siblings: hidden.siblings.map(Value::known),
            ea_pk: Value::known(hidden.ea_pk),
            bits: hidden.bits.map(Value::known),
            randomness: hidden.randomness.map(Value::known),
        }
    }

    pub fn public_inputs(&self) -> [pallas::Base; PUBLIC_INPUT_COUNT] {
        let PublicValues {
            root,
            poll_id,
            nullifier,
            rk: [rk_x, rk_y],
            ea_pk: [ea_pk_x, ea_pk_y],
            ciphertexts,
        } = self.public;
        let mut public_inputs = vec![root, poll_id, nullifier, rk_x, rk_y, ea_pk_x, ea_pk_y];
        public_inputs.extend(ciphertexts.as_flattened());
        public_inputs
            .try_into()
            .expect("every public value is here")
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
