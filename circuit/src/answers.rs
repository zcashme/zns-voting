use std::{collections::BTreeMap, fmt};

use crate::poll::{AnswerError, Question, Round, VoteOption};

/// A voter's answers to a round's questions. Start with [`Round::answers`].
///
/// A question can be left out: no vote is cast on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answers {
    round: Round,
    option_index_by_question_number: BTreeMap<u32, u32>,
}

impl Round {
    pub fn answers(&self) -> Answers {
        Answers {
            round: self.clone(),
            option_index_by_question_number: BTreeMap::new(),
        }
    }
}

impl Answers {
    /// Finds the question by its title and the option by its label. A later choice for the same
    /// question replaces an earlier one.
    ///
    /// Titles and labels can repeat within a round. A repeated one is refused here, and
    /// [`Self::choose_by_number`] can be used instead.
    pub fn choose(self, question_title: &str, option_label: &str) -> Result<Self, ChooseError> {
        let questions = self.round.questions();
        let question_index = position_of(question_title, questions.iter().map(Question::title))?;
        let options = questions[question_index].options();
        let option_index = position_of(option_label, options.iter().map(VoteOption::label))?;
        Ok(self.with(question_index as u32 + 1, option_index as u32))
    }

    /// Question number 1 and option 0 are the first.
    pub fn choose_by_number(
        self,
        question_number: u32,
        option_index: u32,
    ) -> Result<Self, AnswerError> {
        self.round.check_answer(question_number, option_index)?;
        Ok(self.with(question_number, option_index))
    }

    fn with(mut self, question_number: u32, option_index: u32) -> Self {
        self.option_index_by_question_number
            .insert(question_number, option_index);
        self
    }

    pub fn round(&self) -> &Round {
        &self.round
    }

    /// Each answered question's number with its option, in the round's order.
    pub fn choices(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.option_index_by_question_number
            .iter()
            .map(|(question_number, option_index)| (*question_number, *option_index))
    }
}

fn position_of<'text>(
    wanted: &str,
    texts: impl Iterator<Item = &'text str>,
) -> Result<usize, ChooseError> {
    let mut matches = texts.enumerate().filter(|(_, text)| *text == wanted);
    match (matches.next(), matches.next()) {
        (Some((position, _)), None) => Ok(position),
        (None, _) => Err(ChooseError::NotFound(wanted.into())),
        (Some(_), Some(_)) => Err(ChooseError::Repeated(wanted.into())),
    }
}

/// Each holds the title or label that was asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChooseError {
    NotFound(String),
    Repeated(String),
}

impl fmt::Display for ChooseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(text) => write!(formatter, "there is no {text:?} to choose"),
            Self::Repeated(text) => write!(formatter, "{text:?} is there more than once"),
        }
    }
}

impl std::error::Error for ChooseError {}
