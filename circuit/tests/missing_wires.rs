mod support;

use std::{
    collections::{BTreeSet, HashMap},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

use support::{
    cell_tampering::{
        accepts_with_replacements, broken_rules_with_replacements, record_cells, RecordedCell,
    },
    fixtures::*,
    requirements::HiddenValues,
};
use zns_voting_circuit::backend::pasta_curves::pallas;

struct VotePair {
    alices: Vote,
    others: Vote,
    alices_cells: Vec<RecordedCell>,
    others_cells: Vec<RecordedCell>,
}

type HiddenChange = fn(&mut HiddenValues, &HiddenValues);

const ONE_VALUE_FROM_BOB: [(&str, HiddenChange); 10] = [
    ("Bob's ak", |hidden, bobs| hidden.ak = bobs.ak),
    ("negated ak", |hidden, _| hidden.ak = -hidden.ak),
    ("Bob's nk", |hidden, bobs| hidden.nk = bobs.nk),
    ("Bob's g_d", |hidden, bobs| hidden.g_d = bobs.g_d),
    ("negated g_d", |hidden, _| hidden.g_d = -hidden.g_d),
    ("Bob's pk_d", |hidden, bobs| hidden.pk_d = bobs.pk_d),
    ("negated pk_d", |hidden, _| hidden.pk_d = -hidden.pk_d),
    ("Bob's entry number", |hidden, bobs| {
        hidden.entry_number = bobs.entry_number
    }),
    ("Bob's first sibling", |hidden, bobs| {
        hidden.siblings[0] = bobs.siblings[0]
    }),
    ("the other side", |hidden, _| {
        hidden.is_right_child[0] ^= true
    }),
];

impl VotePair {
    fn new(alices: Vote, others: Vote) -> Self {
        let alices_cells = record_cells(&alices.circuit(), alices.public_inputs());
        let others_cells = record_cells(&others.circuit(), others.public_inputs());
        assert_eq!(alices_cells.len(), others_cells.len());
        Self {
            alices,
            others,
            alices_cells,
            others_cells,
        }
    }

    fn alice_and_bob() -> Self {
        let voter_list = VoterList::example();
        Self::new(
            Vote::new(&voter_list.witness(&alice(), 0), poll_id("first")),
            Vote::new(&voter_list.witness(&bob(), 2), poll_id("second")),
        )
    }

    /// Alice with Bob, then Alice with herself after one hidden value changed. The second kind
    /// finds a value that two checks use without a wire between them.
    fn all() -> Vec<(&'static str, Self)> {
        let Self { alices, others, .. } = Self::alice_and_bob();
        let changed = ONE_VALUE_FROM_BOB.map(|(name, change)| {
            let mut hidden = alices.hidden.clone();
            change(&mut hidden, &others.hidden);
            (name, Vote::fitting(hidden, alices.public.poll_id))
        });
        [("Bob's vote", others)]
            .into_iter()
            .chain(changed)
            .map(|(name, other)| (name, Self::new(alices.clone(), other)))
            .collect()
    }

    fn accepts_whole(&self, vote: &Vote, cells: &[RecordedCell]) -> bool {
        let replacements = cells.iter().map(|cell| (cell.position, cell.value));
        accepts_with_replacements(
            &self.alices.circuit(),
            vote.public_inputs(),
            replacements.collect(),
        )
    }

    fn differing_sections(&self) -> Vec<&str> {
        let cells = self.alices_cells.iter().zip(&self.others_cells);
        cells
            .filter(|(alices, others)| alices.value != others.value)
            .map(|(alices, _)| alices.section.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Whether the circuit accepts cells taken from both votes. Taking everything from one vote
    /// is not a mixture.
    fn accepts_mixture(&self, is_others: impl Fn(&RecordedCell) -> bool) -> bool {
        let mut public_inputs = self.alices.public_inputs();
        let mut replacements = HashMap::new();
        for (alices_cell, others_cell) in self.alices_cells.iter().zip(&self.others_cells) {
            assert_eq!(alices_cell.position, others_cell.position);
            let (owner, cell) = if is_others(others_cell) {
                (&self.others, others_cell)
            } else {
                (&self.alices, alices_cell)
            };
            replacements.insert(cell.position, cell.value);
            let rows = match others_cell.section.as_str() {
                "voter tree" => 0..1,
                "nullifier" => 2..3,
                "randomized key" => 3..5,
                _ => 0..0,
            };
            public_inputs[rows.clone()].copy_from_slice(&owner.public_inputs()[rows]);
        }
        let is_whole = |vote: &Vote, cells: &[RecordedCell], public_inputs| {
            vote.public_inputs() == public_inputs
                && cells
                    .iter()
                    .all(|cell| replacements[&cell.position] == cell.value)
        };
        [&self.alices, &self.others].into_iter().any(|poll_owner| {
            public_inputs[1] = poll_owner.public.poll_id;
            !is_whole(&self.alices, &self.alices_cells, public_inputs)
                && !is_whole(&self.others, &self.others_cells, public_inputs)
                && accepts_with_replacements(
                    &self.alices.circuit(),
                    public_inputs,
                    replacements.clone(),
                )
        })
    }
}

const ENOUGH_FINDINGS: usize = 3;

fn find_all(count: usize, check: impl Fn(usize) -> bool + Sync) -> Vec<usize> {
    find_up_to(ENOUGH_FINDINGS, count, check)
}

fn find_up_to(limit: usize, count: usize, check: impl Fn(usize) -> bool + Sync) -> Vec<usize> {
    let (next, found_count) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let worker_count = thread::available_parallelism().map_or(1, usize::from);
    thread::scope(|scope| {
        let workers: Vec<_> = (0..worker_count)
            .map(|_| {
                scope.spawn(|| {
                    let mut found = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        if index >= count || found_count.load(Ordering::Relaxed) >= limit {
                            return found;
                        }
                        if check(index) {
                            found_count.fetch_add(1, Ordering::Relaxed);
                            found.push(index);
                        }
                    }
                })
            })
            .collect();
        let mut found: Vec<_> = workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect();
        found.sort_unstable();
        found
    })
}

#[test]
fn whole_votes_survive_the_mixing_machinery() {
    let votes = VotePair::alice_and_bob();
    assert!(votes.accepts_whole(&votes.alices, &votes.alices_cells));
    assert!(votes.accepts_whole(&votes.others, &votes.others_cells));
}

#[test]
fn a_whole_vote_with_another_public_value_is_refused() {
    let votes = VotePair::alice_and_bob();
    let bobs_cells = votes.others_cells.iter();
    let bobs_cells: HashMap<_, _> = bobs_cells.map(|cell| (cell.position, cell.value)).collect();
    for row in 0..5 {
        let mut public_inputs = votes.others.public_inputs();
        public_inputs[row] += pallas::Base::one();
        assert!(
            !accepts_with_replacements(&votes.alices.circuit(), public_inputs, bobs_cells.clone()),
            "public input {row} is not wired"
        );
    }
}

#[test]
fn no_mixture_of_parts_is_accepted() {
    for (name, votes) in VotePair::all() {
        let sections = votes.differing_sections();
        let accepted = find_all(1 << sections.len(), |mixture| {
            votes.accepts_mixture(|cell| {
                let section = sections.iter().position(|name| *name == cell.section);
                section.is_some_and(|section| mixture >> section & 1 == 1)
            })
        });
        let others_parts = |mixture: &usize| -> Vec<_> {
            let is_others = |index: &usize| mixture >> index & 1 == 1;
            (0..sections.len())
                .filter(is_others)
                .map(|index| sections[index])
                .collect()
        };
        assert!(
            accepted.is_empty(),
            "Alice's vote accepted with these parts of {name}: {:?}",
            accepted.iter().map(others_parts).collect::<Vec<_>>()
        );
    }
}

#[test]
fn alice_and_bob_differ_in_every_part() {
    let votes = VotePair::alice_and_bob();
    let sections = votes.differing_sections();
    assert!(sections.len() >= 11, "{sections:?}");
}

#[test]
fn no_switch_halfway_is_accepted() {
    for (name, votes) in VotePair::all() {
        let region_count = votes.alices_cells.last().unwrap().region + 1;
        let accepted = find_all(2 * region_count, |index| {
            let (switch, others_first) = (index / 2, index % 2 == 1);
            votes.accepts_mixture(|cell| (cell.region < switch) == others_first)
        });
        let descriptions: Vec<_> = accepted
            .iter()
            .map(|index| {
                let mut cells = votes.alices_cells.iter();
                cells.find(|cell| cell.region >= index / 2).unwrap()
            })
            .map(|cell| &cell.description)
            .collect();
        assert!(
            accepted.is_empty(),
            "Alice's vote and {name} accepted with a switch at: {descriptions:#?}"
        );
    }
}

#[test]
fn labels_are_wired_to_constants() {
    let votes = VotePair::alice_and_bob();
    let cells = &votes.alices_cells;
    for label in ["voter entry label", "nullifier label"] {
        let is_label = |cell: &&RecordedCell| cell.description.ends_with(label);
        let label_value = cells.iter().find(is_label).unwrap().value;
        let replacements = cells
            .iter()
            .filter(|cell| cell.value == label_value)
            .map(|cell| (cell.position, label_value + pallas::Base::one()))
            .collect();
        let broken_rules = broken_rules_with_replacements(
            &votes.alices.circuit(),
            votes.alices.public_inputs(),
            replacements,
        );
        assert!(
            broken_rules
                .iter()
                .any(|rule| rule.contains("Equality") && rule.contains("Fixed")),
            "{label}: {broken_rules:#?}"
        );
    }
}

fn find_free_cells(step: usize) -> Vec<String> {
    let votes = VotePair::alice_and_bob();
    let cells = &votes.alices_cells;
    let free = find_up_to(usize::MAX, cells.len().div_ceil(step), |index| {
        let cell = &cells[index * step];
        let replacement = cell.value + pallas::Base::one();
        accepts_with_replacements(
            &votes.alices.circuit(),
            votes.alices.public_inputs(),
            HashMap::from([(cell.position, replacement)]),
        )
    });
    free.iter()
        .map(|index| cells[index * step].description.clone())
        .collect()
}

/// Helper cells inside Zcash's gadgets that their own rules multiply by zero: two padding cells
/// at the end of a Sinsemilla hash, and the inverse of `x_q - x_p` when a point is doubled.
const CELLS_MULTIPLIED_BY_ZERO: [&str; 3] = [
    "address is mine / CommitIvk / Hash ak||nk / commit / M / hash_to_point / dummy lambda2",
    "address is mine / CommitIvk / Hash ak||nk / commit / M / hash_to_point / dummy x_p",
    "address is mine / [ivk] g_d / variable-base scalar mul / variable-base scalar mul / α",
];

#[test]
fn sampled_cells_cannot_be_changed() {
    let free = find_free_cells(23);
    let unexpected: Vec<_> = free
        .iter()
        .filter(|cell| !CELLS_MULTIPLIED_BY_ZERO.contains(&cell.as_str()))
        .collect();
    assert!(unexpected.is_empty(), "{unexpected:#?}");
}

#[test]
#[ignore = "checks all 7,530 cells, which takes minutes"]
fn no_other_cell_can_be_changed() {
    assert_eq!(find_free_cells(1), CELLS_MULTIPLIED_BY_ZERO);
}
