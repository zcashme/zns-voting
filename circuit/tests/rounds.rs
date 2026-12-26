mod support;

use std::collections::HashSet;

use support::{fixtures::*, rounds::*};
use zns_voting_circuit::backend::pasta_curves::{group::ff::PrimeField, pallas};
use zns_voting_circuit::{
    name_vote::{NameVoteProvingKey, NameVoteVerifyingKey, VerificationError},
    poll::{
        AnswerError, Question, Round, RoundError, RoundSetup, VoteOption, MAX_OPTIONS,
        MAX_QUESTIONS,
    },
};

fn root() -> pallas::Base {
    pallas::Base::from(77)
}

fn round_of(questions: Vec<Question>) -> Result<Round, RoundError> {
    Round::new(example_setup(root()), questions)
}

fn every_id(round: &Round) -> Vec<[u8; 32]> {
    let question_numbers = 1..=round.questions().len() as u32;
    let poll_ids = question_numbers.map(|number| round.poll_id(number).unwrap());
    let ids = [round.id()].into_iter().chain(poll_ids);
    ids.map(|id| id.to_repr()).collect()
}

fn letters(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("option {index}")).collect()
}

fn question_with_options(count: usize) -> Result<Question, RoundError> {
    let labels = letters(count);
    let labels: Vec<_> = labels.iter().map(String::as_str).collect();
    Question::new("A question", "", "", options(&labels))
}

#[test]
fn a_round_has_between_one_and_fifty_questions() {
    let questions = |count| vec![question("A question", &["Yes", "No"]); count];
    assert_eq!(round_of(questions(0)).unwrap_err(), RoundError::NoQuestions);
    assert_eq!(round_of(questions(1)).unwrap().questions().len(), 1);
    assert_eq!(
        round_of(questions(MAX_QUESTIONS))
            .unwrap()
            .questions()
            .len(),
        50
    );
    assert_eq!(
        round_of(questions(MAX_QUESTIONS + 1)).unwrap_err(),
        RoundError::TooManyQuestions
    );
}

#[test]
fn a_question_has_between_two_and_eight_options() {
    assert_eq!(
        question_with_options(0).unwrap_err(),
        RoundError::TooFewOptions
    );
    assert_eq!(
        question_with_options(1).unwrap_err(),
        RoundError::TooFewOptions
    );
    assert_eq!(question_with_options(2).unwrap().options().len(), 2);
    assert_eq!(
        question_with_options(MAX_OPTIONS).unwrap().options().len(),
        8
    );
    assert_eq!(
        question_with_options(MAX_OPTIONS + 1).unwrap_err(),
        RoundError::TooManyOptions
    );
}

#[test]
fn a_question_needs_a_title() {
    let untitled = Question::new("", "described", "", options(&["Yes", "No"]));
    assert_eq!(untitled.unwrap_err(), RoundError::EmptyQuestionTitle);
}

#[test]
fn an_option_needs_an_ascii_label() {
    assert_eq!(
        VoteOption::new("", "described").unwrap_err(),
        RoundError::EmptyOptionLabel
    );
    assert_eq!(
        VoteOption::new("Sí", "").unwrap_err(),
        RoundError::NonAsciiOptionLabel
    );
    assert_eq!(VoteOption::new("Yes", "Sí, claro").unwrap().label(), "Yes");
}

#[test]
fn a_round_names_its_chain() {
    let mut setup = example_setup(root());
    setup.chain_id.clear();
    assert_eq!(
        Round::new(setup, example_questions()).unwrap_err(),
        RoundError::EmptyChainId
    );
}

#[test]
fn the_same_round_always_has_the_same_ids() {
    assert_eq!(
        every_id(&example_round(root())),
        every_id(&example_round(root()))
    );
}

#[test]
fn every_field_changes_every_id() {
    let setup_changes: [fn(&mut RoundSetup); 9] = [
        |setup| setup.chain_id.push('x'),
        |setup| setup.creation_height += 1,
        |setup| setup.snapshot_height += 1,
        |setup| setup.snapshot_block_hash[31] ^= 1,
        |setup| setup.voter_list_root += pallas::Base::one(),
        |setup| setup.end_time += 1,
        |setup| setup.title.push('x'),
        |setup| setup.description.push('x'),
        |setup| setup.discussion_url.push('x'),
    ];
    let mut rounds: Vec<_> = setup_changes
        .iter()
        .map(|change| {
            let mut setup = example_setup(root());
            change(&mut setup);
            Round::new(setup, example_questions()).unwrap()
        })
        .collect();

    let changed_last_question: [fn() -> Question; 8] = [
        || Question::new("Pick a logo!", "", "", options(&["A", "B", "C", "D"])).unwrap(),
        || Question::new("Pick a logo", "x", "", options(&["A", "B", "C", "D"])).unwrap(),
        || Question::new("Pick a logo", "", "x", options(&["A", "B", "C", "D"])).unwrap(),
        || question("Pick a logo", &["A", "B", "C", "E"]),
        || question("Pick a logo", &["A", "B", "D", "C"]),
        || question("Pick a logo", &["A", "B", "C"]),
        || question("Pick a logo", &["A", "B", "C", "D", "E"]),
        || {
            let mut options = options(&["A", "B", "C"]);
            options.push(VoteOption::new("D", "x").unwrap());
            Question::new("Pick a logo", "", "", options).unwrap()
        },
    ];
    for changed in changed_last_question {
        let mut questions = example_questions();
        *questions.last_mut().unwrap() = changed();
        rounds.push(round_of(questions).unwrap());
    }
    let mut swapped = example_questions();
    swapped.swap(0, 1);
    rounds.push(round_of(swapped).unwrap());
    let mut one_fewer = example_questions();
    one_fewer.pop();
    rounds.push(round_of(one_fewer).unwrap());

    let original = every_id(&example_round(root()));
    let mut seen: HashSet<_> = original.iter().copied().collect();
    assert_eq!(seen.len(), original.len());
    for (index, round) in rounds.iter().enumerate() {
        for id in every_id(round) {
            assert!(seen.insert(id), "change {index} left an ID as it was");
        }
    }
}

#[test]
fn text_cannot_slide_between_neighbouring_fields() {
    let round_with = |title: &str, description: &str, url: &str, first_question: Question| {
        let mut setup = example_setup(root());
        setup.title = title.into();
        setup.description = description.into();
        setup.discussion_url = url.into();
        let second_question = question("Second", &["Yes", "No"]);
        Round::new(setup, vec![first_question, second_question])
            .unwrap()
            .id()
    };
    let first = |title: &str, description: &str, url: &str, labels: [(&str, &str); 2]| {
        let options = labels.map(|(label, description)| VoteOption::new(label, description));
        let options = options.map(Result::unwrap).to_vec();
        Question::new(title, description, url, options).unwrap()
    };
    let plain = || first("First", "about", "link", [("Yes", "aye"), ("No", "nay")]);
    let ids = [
        round_with("ab", "c", "d", plain()),
        round_with("a", "bc", "d", plain()),
        round_with("ab", "", "cd", plain()),
        round_with("ab", "cd", "", plain()),
        round_with("abcd", "", "", plain()),
        round_with(
            "ab",
            "c",
            "d",
            first("Firstabout", "", "link", [("Yes", "aye"), ("No", "nay")]),
        ),
        round_with(
            "ab",
            "c",
            "d",
            first("First", "aboutlink", "", [("Yes", "aye"), ("No", "nay")]),
        ),
        round_with(
            "ab",
            "c",
            "d",
            first("First", "about", "link", [("Yesaye", ""), ("No", "nay")]),
        ),
        round_with(
            "ab",
            "c",
            "d",
            first("First", "about", "link", [("Yes", "ayeNo"), ("nay", "")]),
        ),
        round_with(
            "ab",
            "c",
            "dFirst",
            first("about", "link", "", [("Yes", "aye"), ("No", "nay")]),
        ),
    ];
    let distinct: HashSet<_> = ids.iter().map(|id| id.to_repr()).collect();
    assert_eq!(distinct.len(), ids.len());
}

#[test]
fn an_option_cannot_slide_into_the_next_question() {
    let three_then_two = round_of(vec![
        question("First", &["A", "B", "C"]),
        question("Second", &["D", "E"]),
    ]);
    let two_then_three = round_of(vec![
        question("First", &["A", "B"]),
        question("C", &["Second", "D", "E"]),
    ]);
    assert_ne!(three_then_two.unwrap().id(), two_then_three.unwrap().id());
}

#[test]
fn every_question_has_its_own_poll_id() {
    let fifty = vec![question("The same question", &["Yes", "No"]); MAX_QUESTIONS];
    let ids = every_id(&round_of(fifty).unwrap());
    let distinct: HashSet<_> = ids.iter().collect();
    assert_eq!(distinct.len(), MAX_QUESTIONS + 1);
}

#[test]
fn only_the_rounds_own_questions_have_a_poll_id() {
    let round = example_round(root());
    for question_number in [0, 4, 5, u32::MAX] {
        assert_eq!(
            round.poll_id(question_number).unwrap_err(),
            AnswerError::NoSuchQuestion
        );
    }
}

#[test]
fn an_answer_is_one_of_the_questions_options() {
    let round = example_round(root());
    for (question_number, option_count) in [(1, 2), (2, 3), (3, 4)] {
        for option_index in 0..option_count {
            round.check_answer(question_number, option_index).unwrap();
        }
        for option_index in [option_count, option_count + 1, u32::MAX] {
            assert_eq!(
                round
                    .check_answer(question_number, option_index)
                    .unwrap_err(),
                AnswerError::NoSuchOption
            );
        }
    }
    for question_number in [0, 4, u32::MAX] {
        assert_eq!(
            round.check_answer(question_number, 0).unwrap_err(),
            AnswerError::NoSuchQuestion
        );
    }
}

#[test]
fn a_vote_counts_for_one_question_only() {
    let voter_list = VoterList::example();
    let round = example_round(voter_list.root());
    let first_poll = round.poll_id(1).unwrap();
    let second_poll = round.poll_id(2).unwrap();
    let randomizer = random_scalar();
    let witness = voter_list.witness_with_randomizer(&alice(), 0, randomizer);

    let (statement, proof) = NameVoteProvingKey::build()
        .prove(&witness, first_poll, system_rng())
        .unwrap();
    let verifying_key = NameVoteVerifyingKey::build();
    verifying_key.verify(&statement, &proof).unwrap();
    assert_eq!(statement.poll_id, first_poll);
    assert_eq!(statement.voter_list_root, round.setup().voter_list_root);

    let mut for_the_second_question = statement.clone();
    for_the_second_question.poll_id = second_poll;
    assert_eq!(
        verifying_key.verify(&for_the_second_question, &proof),
        Err(VerificationError::InvalidProof)
    );

    let second_statement = witness.statement(second_poll).unwrap();
    assert_ne!(statement.nullifier, second_statement.nullifier);
    for_the_second_question.nullifier = second_statement.nullifier;
    assert_eq!(
        verifying_key.verify(&for_the_second_question, &proof),
        Err(VerificationError::InvalidProof)
    );
}

#[test]
fn a_vote_in_one_round_does_not_count_in_another() {
    let voter_list = VoterList::example();
    let round = example_round(voter_list.root());
    let mut later_setup = example_setup(voter_list.root());
    later_setup.creation_height += 1;
    let later_round = Round::new(later_setup, example_questions()).unwrap();
    let witness = voter_list.witness(&alice(), 0);
    let nullifier = |round: &Round| {
        let poll_id = round.poll_id(1).unwrap();
        witness.statement(poll_id).unwrap().nullifier
    };
    assert_ne!(nullifier(&round), nullifier(&later_round));
}
