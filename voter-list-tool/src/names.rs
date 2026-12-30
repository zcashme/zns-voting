//! Who owns each name, worked out from the registry's transactions as zns-resolver does.

use std::collections::BTreeMap;

use zcash_address::unified::{self, Encoding, Revision};
use zns_verify::{
    authorized_transition, name_note_rseed, Action, Memo, NameNote, PrevCmx, Tip, Transition,
};
use zns_voter_list::Network;

use crate::{
    wallet_db::{ReceivedNote, RegistryTransaction},
    Registry,
};

struct LiveName {
    address: String,
    /// The name's latest note.
    tip: Tip,
    tip_nullifier: [u8; 32],
}

/// Every live name and its address, sorted by name, after these transactions.
pub(crate) fn live_names(
    registry: &Registry<'_>,
    transactions: &[RegistryTransaction],
) -> Vec<(String, String)> {
    let mut names = BTreeMap::new();
    let mut live_anchors = Vec::new();
    for transaction in transactions {
        let claimed = apply(registry.network, transaction, &mut names, &live_anchors);
        if claimed || transaction.height == registry.birthday {
            let anchors = transaction
                .received
                .iter()
                .filter(|note| note.value == 0 && !is_name_note(registry.network, note));
            live_anchors.extend(anchors.map(|note| note.nullifier));
        }
        live_anchors.retain(|anchor| !transaction.spent.contains(anchor));
    }
    names
        .into_iter()
        .map(|(name, live)| (name, live.address))
        .collect()
}

/// Makes the change this transaction's Name Note asks for, if the registry authorized it. Says
/// whether it was a claim.
fn apply(
    network: Network,
    transaction: &RegistryTransaction,
    names: &mut BTreeMap<String, LiveName>,
    live_anchors: &[[u8; 32]],
) -> bool {
    let (name_notes, others): (Vec<_>, Vec<_>) = transaction
        .received
        .iter()
        .partition(|note| is_name_note(network, note));
    let [received] = name_notes[..] else {
        return false;
    };
    let memo = Memo::from_bytes(&received.memo).expect("a Name Note's memo was read before");
    let note = NameNote::parse(&memo).expect("a Name Note's memo was read before");

    let name = note.name().as_str();
    let live = names.get(name);
    let live_nullifiers: Vec<_> = names.values().map(|live| live.tip_nullifier).collect();
    let authorized = authorized_transition(&Transition {
        note: &note,
        tip: live.map(|live| &live.tip),
        tip_nullifier: live.map(|live| &live.tip_nullifier),
        revealed: &transaction.spent,
        live_names: &live_nullifiers,
        live_anchors,
        single_name_note: true,
        claim_successor: matches!(others[..], [anchor] if anchor.value == 0),
    });
    if !authorized {
        return false;
    }

    let action = note.action();
    if action == Action::Release {
        names.remove(name);
    } else {
        let live = LiveName {
            address: note.ua().as_str().to_owned(),
            tip: Tip {
                action,
                cmx: received.commitment,
            },
            tip_nullifier: received.nullifier,
        };
        names.insert(name.to_owned(), live);
    }
    action == Action::Claim
}

/// Whether the memo is a Name Note's, the note was made from that memo, and the address is one the
/// registry could have written. Anyone can make such a note: this does not say who did.
fn is_name_note(network: Network, received: &ReceivedNote) -> bool {
    let Ok(memo) = Memo::from_bytes(&received.memo) else {
        return false;
    };
    let (Ok(note), Some(fields)) = (NameNote::parse(&memo), memo.fields()) else {
        return false;
    };
    let previous = note.prev().unwrap_or(PrevCmx::ZERO);
    name_note_rseed(fields, previous.as_bytes()) == received.rseed
        && matches!(
            unified::Address::decode(note.ua().as_str()),
            Ok((of, Revision::R0 | Revision::R2, _)) if of == network
        )
}
