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
use zns_voting_circuit::{name_vote::PUBLIC_INPUT_COUNT, poll::MAX_OPTIONS};

/// The parts that prove what a vote says. The other parts prove who may cast it.
///
/// The two halves share no hidden value: the whole answer of one vote goes with the voter of
/// another, for whoever knows that answer's bits and randomness. Within a half, every part is
/// wired to the others.
const ANSWER_SECTIONS: [&str; 3] = ["witness bits", "ciphertexts", "at most one bit"];
/// The public values of the answer: the ciphertexts.
const ANSWER_ROWS: std::ops::Range<usize> = 7..PUBLIC_INPUT_COUNT;

fn is_answer(section: &str) -> bool {
    ANSWER_SECTIONS.contains(&section)
}

struct VotePair {
    alices: Vote,
    others: Vote,
    alices_cells: Vec<RecordedCell>,
    others_cells: Vec<RecordedCell>,
}

type HiddenChange = fn(&mut HiddenValues, &HiddenValues);

const ONE_VALUE_FROM_BOB: [(&str, HiddenChange); 13] = [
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
    ("Bob's bits", |hidden, bobs| hidden.bits = bobs.bits),
    ("Bob's third bit", |hidden, bobs| {
        hidden.bits[2] = bobs.bits[2];
    }),
    ("Bob's randomness", |hidden, bobs| {
        hidden.randomness = bobs.randomness;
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

    /// Whether the circuit accepts cells taken from both votes. Taking the whole of each half
    /// from one vote is not a mixture.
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
                "ciphertexts" => 7..39,
                _ => 0..0,
            };
            public_inputs[rows.clone()].copy_from_slice(&owner.public_inputs()[rows]);
        }
        let half_is_from =
            |answer_half: bool,
             vote: &Vote,
             cells: &[RecordedCell],
             public_inputs: &[pallas::Base; PUBLIC_INPUT_COUNT]| {
                let is_in_half = |row: &usize| ANSWER_ROWS.contains(row) == answer_half;
                let mut rows = (0..PUBLIC_INPUT_COUNT).filter(is_in_half);
                rows.all(|row| vote.public_inputs()[row] == public_inputs[row])
                    && cells
                        .iter()
                        .filter(|cell| is_answer(&cell.section) == answer_half)
                        .all(|cell| replacements[&cell.position] == cell.value)
            };
        let is_whole = |public_inputs: &[pallas::Base; PUBLIC_INPUT_COUNT]| {
            [false, true].into_iter().all(|answer_half| {
                half_is_from(answer_half, &self.alices, &self.alices_cells, public_inputs)
                    || half_is_from(answer_half, &self.others, &self.others_cells, public_inputs)
            })
        };
        [&self.alices, &self.others].into_iter().any(|poll_owner| {
            public_inputs[1] = poll_owner.public.poll_id;
            !is_whole(&public_inputs)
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
    for row in 0..PUBLIC_INPUT_COUNT {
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
        for answer_half in [false, true] {
            let sections = votes.differing_sections();
            let is_in_half = |section: &&str| is_answer(section) == answer_half;
            let sections: Vec<&str> = sections.into_iter().filter(is_in_half).collect();
            no_mixture_of_these_parts_is_accepted(name, &votes, &sections);
        }
    }
}

fn no_mixture_of_these_parts_is_accepted(name: &str, votes: &VotePair, sections: &[&str]) {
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

#[test]
fn the_whole_answer_of_one_vote_goes_with_the_voter_of_another() {
    let votes = VotePair::alice_and_bob();
    let mut public_inputs = votes.alices.public_inputs();
    public_inputs[ANSWER_ROWS].copy_from_slice(&votes.others.public_inputs()[ANSWER_ROWS]);
    let cells = votes.alices_cells.iter().zip(&votes.others_cells);
    let replacements = cells.map(|(alices, bobs)| {
        let cell = if is_answer(&bobs.section) {
            bobs
        } else {
            alices
        };
        (cell.position, cell.value)
    });
    assert!(accepts_with_replacements(
        &votes.alices.circuit(),
        public_inputs,
        replacements.collect()
    ));
}

#[test]
fn alice_and_bob_differ_in_every_part() {
    let votes = VotePair::alice_and_bob();
    let sections = votes.differing_sections();
    assert!(sections.len() >= 14, "{sections:?}");
    for section in ["ciphertexts", "at most one bit", "witness bits"] {
        assert!(
            sections.contains(&section),
            "{section} is missing from {sections:?}"
        );
    }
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

/// The public rows of one option's `c1`, then of its `c2`.
fn ciphertext_rows(option: usize) -> [std::ops::Range<usize>; 2] {
    let first = ANSWER_ROWS.start + 4 * option;
    [first..first + 2, first + 2..first + 4]
}

/// The mixtures above take a whole section from one vote, so they cannot see a wire missing
/// between two gadgets of one ciphertext. Here a stretch of one ciphertext's regions comes from
/// the other vote, with either vote's `c1` and `c2`.
///
/// The whole of a ciphertext is left out: its randomness is its own, so another vote's whole
/// ciphertext for the same bit fits.
#[test]
fn no_borrowed_stretch_of_a_ciphertext_is_accepted() {
    for (name, votes) in VotePair::all() {
        if !votes.differing_sections().contains(&"ciphertexts") {
            continue;
        }
        let regions: BTreeSet<usize> = votes
            .alices_cells
            .iter()
            .filter(|cell| cell.section == "ciphertexts")
            .map(|cell| cell.region)
            .collect();
        let regions: Vec<usize> = regions.into_iter().collect();
        assert_eq!(regions.len() % MAX_OPTIONS, 0);
        let per_option = regions.len() / MAX_OPTIONS;
        let stretches: Vec<(usize, usize)> = (0..per_option)
            .flat_map(|start| (start + 1..=per_option).map(move |end| (start, end)))
            .filter(|stretch| *stretch != (0, per_option))
            .collect();
        // Alice votes for option 0 and Bob for option 2: their bits differ in both.
        for option in [0, 2] {
            let regions = &regions[option * per_option..(option + 1) * per_option];
            let accepted = find_all(4 * stretches.len(), |index| {
                let ((start, end), publics) = (stretches[index / 4], index % 4);
                let borrowed = &regions[start..end];
                let mut public_inputs = votes.alices.public_inputs();
                for (choice, rows) in ciphertext_rows(option).into_iter().enumerate() {
                    if publics >> choice & 1 == 1 {
                        public_inputs[rows.clone()]
                            .copy_from_slice(&votes.others.public_inputs()[rows]);
                    }
                }
                let cells = votes.alices_cells.iter().zip(&votes.others_cells);
                let mut is_changed = public_inputs != votes.alices.public_inputs();
                let replacements = cells.map(|(alices, others)| {
                    let cell = if borrowed.contains(&others.region) {
                        is_changed |= alices.value != others.value;
                        others
                    } else {
                        alices
                    };
                    (cell.position, cell.value)
                });
                let replacements: HashMap<_, _> = replacements.collect();
                is_changed
                    && accepts_with_replacements(
                        &votes.alices.circuit(),
                        public_inputs,
                        replacements,
                    )
            });
            let descriptions: Vec<_> = accepted
                .iter()
                .map(|index| {
                    let (start, end) = stretches[index / 4];
                    let first = regions[start];
                    let mut cells = votes.alices_cells.iter();
                    let cell = cells.find(|cell| cell.region == first).unwrap();
                    format!("{} regions from {}", end - start, cell.description)
                })
                .collect();
            assert!(
                accepted.is_empty(),
                "Alice's vote accepted with a stretch of option {option}'s ciphertext from \
                 {name}: {descriptions:#?} ({per_option} regions for each option)"
            );
        }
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

/// The same kind of helper cell in the gadgets of the ciphertexts.
///
/// Alice votes for option 0, so every other bit is 0. `[0] G` is the identity: the gadget gets it
/// by adding a point to its negative, which leaves two inverses unused, and adding the identity
/// to `[r] ea_pk` leaves a third unused. The fourth is unused only when `r` is odd, which is when
/// the last step of `[r] ea_pk` adds the identity.
struct CiphertextCellsMultipliedByZero {
    always: BTreeSet<String>,
    when_r_is_odd: BTreeSet<String>,
}

impl CiphertextCellsMultipliedByZero {
    fn new() -> Self {
        let masked = |option: usize, inverse: &str| {
            let multiplication = "variable-base scalar mul / variable-base scalar mul";
            format!("ciphertexts / [r {option}] ea_pk / {multiplication} / {inverse}")
        };
        let mut always = BTreeSet::new();
        for option in 0..zns_voting_circuit::poll::MAX_OPTIONS {
            always.insert(masked(option, "α"));
            if option == 0 {
                continue;
            }
            let fixed_base = "base-field elem fixed-base mul of SpendAuthGBase";
            let addition = "Base-field elem fixed-base mul (complete addition)";
            for inverse in ["α", "δ"] {
                always.insert(format!(
                    "ciphertexts / [bit {option}] G / {fixed_base} / {addition} / {inverse}"
                ));
            }
            always.insert(format!(
                "ciphertexts / [bit {option}] G + [r {option}] ea_pk / complete point addition / γ"
            ));
        }
        let options = 0..zns_voting_circuit::poll::MAX_OPTIONS;
        Self {
            always,
            when_r_is_odd: options.map(|option| masked(option, "β")).collect(),
        }
    }
}

#[test]
fn sampled_cells_cannot_be_changed() {
    let free = find_free_cells(23);
    let ciphertexts = CiphertextCellsMultipliedByZero::new();
    let unexpected: Vec<_> = free
        .iter()
        .filter(|cell| !CELLS_MULTIPLIED_BY_ZERO.contains(&cell.as_str()))
        .filter(|cell| !ciphertexts.always.contains(*cell))
        .filter(|cell| !ciphertexts.when_r_is_odd.contains(*cell))
        .collect();
    assert!(unexpected.is_empty(), "{unexpected:#?}");
}

#[test]
#[ignore = "checks every cell, which takes minutes"]
fn no_other_cell_can_be_changed() {
    let free: BTreeSet<String> = find_free_cells(1).into_iter().collect();
    let ciphertexts = CiphertextCellsMultipliedByZero::new();
    let mut expected = ciphertexts.always;
    expected.extend(CELLS_MULTIPLIED_BY_ZERO.map(String::from));
    let missing: Vec<_> = expected.difference(&free).collect();
    assert!(
        missing.is_empty(),
        "these can no longer be changed: {missing:#?}"
    );
    let unexpected: Vec<_> = free
        .difference(&expected)
        .filter(|cell| !ciphertexts.when_r_is_odd.contains(*cell))
        .collect();
    assert!(unexpected.is_empty(), "{unexpected:#?}");
}
