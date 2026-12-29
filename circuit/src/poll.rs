use std::fmt;

use crate::backend::pasta_curves::{group::ff::PrimeField, pallas};

use crate::hashes::{hash_to_field, POLL_ID_LABEL, ROUND_LABEL};

pub const MAX_QUESTIONS: usize = 50;
pub const MIN_OPTIONS: usize = 2;
pub const MAX_OPTIONS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteOption {
    label: String,
    description: String,
}

impl VoteOption {
    pub fn new(label: &str, description: &str) -> Result<Self, RoundError> {
        if label.is_empty() {
            return Err(RoundError::EmptyOptionLabel);
        }
        if !label.is_ascii() {
            return Err(RoundError::NonAsciiOptionLabel);
        }
        Ok(Self {
            label: label.into(),
            description: description.into(),
        })
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn description(&self) -> &str {
        &self.description
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    title: String,
    description: String,
    discussion_url: String,
    options: Vec<VoteOption>,
}

impl Question {
    pub fn new(
        title: &str,
        description: &str,
        discussion_url: &str,
        options: Vec<VoteOption>,
    ) -> Result<Self, RoundError> {
        if title.is_empty() {
            return Err(RoundError::EmptyQuestionTitle);
        }
        if options.len() < MIN_OPTIONS {
            return Err(RoundError::TooFewOptions);
        }
        if options.len() > MAX_OPTIONS {
            return Err(RoundError::TooManyOptions);
        }
        Ok(Self {
            title: title.into(),
            description: description.into(),
            discussion_url: discussion_url.into(),
            options,
        })
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    pub fn discussion_url(&self) -> &str {
        &self.discussion_url
    }

    pub fn options(&self) -> &[VoteOption] {
        &self.options
    }
}

/// Everything about a round but its questions. Unchecked until it goes into a [`Round`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundSetup {
    /// The vote chain the round lives on.
    pub chain_id: String,
    /// The vote chain's block the round was created in.
    pub creation_height: u64,
    /// The Zcash block the voter list was taken at.
    pub snapshot_height: u32,
    pub snapshot_block_hash: [u8; 32],
    pub voter_list_root: pallas::Base,
    /// Seconds since 1970, compared with the vote chain's block time.
    pub end_time: u64,
    pub title: String,
    pub description: String,
    pub discussion_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Round {
    setup: RoundSetup,
    questions: Vec<Question>,
}

impl Round {
    pub fn new(setup: RoundSetup, questions: Vec<Question>) -> Result<Self, RoundError> {
        if setup.chain_id.is_empty() {
            return Err(RoundError::EmptyChainId);
        }
        if questions.is_empty() {
            return Err(RoundError::NoQuestions);
        }
        if questions.len() > MAX_QUESTIONS {
            return Err(RoundError::TooManyQuestions);
        }
        Ok(Self { setup, questions })
    }

    pub fn setup(&self) -> &RoundSetup {
        &self.setup
    }

    /// Question number 1 is first.
    pub fn questions(&self) -> &[Question] {
        &self.questions
    }

    pub fn id(&self) -> pallas::Base {
        let mut bytes = Vec::new();
        let setup = &self.setup;
        write_text(&mut bytes, &setup.chain_id);
        bytes.extend(setup.creation_height.to_le_bytes());
        bytes.extend(setup.snapshot_height.to_le_bytes());
        bytes.extend(setup.snapshot_block_hash);
        bytes.extend(setup.voter_list_root.to_repr());
        bytes.extend(setup.end_time.to_le_bytes());
        write_text(&mut bytes, &setup.title);
        write_text(&mut bytes, &setup.description);
        write_text(&mut bytes, &setup.discussion_url);
        write_count(&mut bytes, self.questions.len());
        for question in &self.questions {
            write_text(&mut bytes, &question.title);
            write_text(&mut bytes, &question.description);
            write_text(&mut bytes, &question.discussion_url);
            write_count(&mut bytes, question.options.len());
            for option in &question.options {
                write_text(&mut bytes, &option.label);
                write_text(&mut bytes, &option.description);
            }
        }
        hash_to_field(ROUND_LABEL, &bytes)
    }

    /// What a vote on this question is tied to. Each question has its own, so an entry's votes on
    /// two questions have different nullifiers.
    pub fn poll_id(&self, question_number: u32) -> Result<pallas::Base, AnswerError> {
        self.question(question_number)?;
        let mut bytes = self.id().to_repr().to_vec();
        bytes.extend(question_number.to_le_bytes());
        Ok(hash_to_field(POLL_ID_LABEL, &bytes))
    }

    /// `option_index` 0 is the question's first option.
    pub fn check_answer(&self, question_number: u32, option_index: u32) -> Result<(), AnswerError> {
        let question = self.question(question_number)?;
        if option_index as usize >= question.options.len() {
            return Err(AnswerError::NoSuchOption);
        }
        Ok(())
    }

    fn question(&self, question_number: u32) -> Result<&Question, AnswerError> {
        (question_number as usize)
            .checked_sub(1)
            .and_then(|index| self.questions.get(index))
            .ok_or(AnswerError::NoSuchQuestion)
    }
}

fn write_text(bytes: &mut Vec<u8>, text: &str) {
    write_count(bytes, text.len());
    bytes.extend(text.as_bytes());
}

fn write_count(bytes: &mut Vec<u8>, count: usize) {
    let count = u32::try_from(count).expect("no round holds four gigabytes");
    bytes.extend(count.to_le_bytes());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RoundError {
    EmptyChainId,
    NoQuestions,
    TooManyQuestions,
    EmptyQuestionTitle,
    TooFewOptions,
    TooManyOptions,
    EmptyOptionLabel,
    NonAsciiOptionLabel,
}

impl fmt::Display for RoundError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyChainId => formatter.write_str("the round names no chain"),
            Self::NoQuestions => formatter.write_str("the round has no questions"),
            Self::TooManyQuestions => {
                write!(formatter, "a round has at most {MAX_QUESTIONS} questions")
            }
            Self::EmptyQuestionTitle => formatter.write_str("a question has no title"),
            Self::TooFewOptions => {
                write!(formatter, "a question has at least {MIN_OPTIONS} options")
            }
            Self::TooManyOptions => {
                write!(formatter, "a question has at most {MAX_OPTIONS} options")
            }
            Self::EmptyOptionLabel => formatter.write_str("an option has no label"),
            Self::NonAsciiOptionLabel => formatter.write_str("an option's label is not ASCII"),
        }
    }
}

impl std::error::Error for RoundError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AnswerError {
    NoSuchQuestion,
    NoSuchOption,
}

impl fmt::Display for AnswerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NoSuchQuestion => "the round has no question with that number",
            Self::NoSuchOption => "the question has no option with that number",
        })
    }
}

impl std::error::Error for AnswerError {}
