use std::{
    future::Future,
    sync::Arc,
    task::{Context, Poll as Readiness, Waker},
};

use super::support::{rounds::*, *};
use crate::{
    poll::{Question, Round, RoundSetup, VoteOption},
    stand_in_server::StandInServer,
    voting_client::run_and_sign_until,
    voting_server::{ServerUnreachable, Submission},
    Answers, ChooseError, Network, SigningDeclined, SigningRequest, VoteSigner, VotingClient,
    VotingError, VotingServer,
};

const LONG_AFTER_NOW: u64 = 100_000_000_000;

/// The example round, ending long after the real clock's now.
fn poll() -> Poll {
    poll_ending_at(LONG_AFTER_NOW)
}

fn poll_ending_at(end_time: u64) -> Poll {
    let round = example_round(&example_voter_tree());
    let setup = RoundSetup {
        end_time,
        ..round.setup().clone()
    };
    let round = Round::new(setup, round.questions().to_vec()).unwrap();
    Poll::with_voter_list(round, &example_registrations())
}

fn client(poll: &Poll, file: &DatabaseFile) -> VotingClient<Arc<StandInServer>> {
    VotingClient::open(file.path(), Network::Main, poll.server.clone()).unwrap()
}

fn answers(poll: &Poll, choices: &[(u32, u32)]) -> Answers {
    let choose = |answers: Answers, (question_number, option_index): &(u32, u32)| {
        answers
            .choose_by_number(*question_number, *option_index)
            .unwrap()
    };
    choices.iter().fold(poll.round.answers(), choose)
}

fn vote(
    client: &VotingClient<Arc<StandInServer>>,
    name: &str,
    wallet: &Wallet,
    answers: &Answers,
) -> Result<(), VotingError> {
    block_on(client.vote(name, wallet.spending_key(), answers))
}

#[test]
fn one_call_votes_with_one_name_only() {
    let (poll, file) = (poll(), DatabaseFile::new());
    let client = client(&poll, &file);
    vote(&client, "alice", &alice(), &answers(&poll, &[(1, 1)])).unwrap();
    assert_eq!(poll.server.totals()[0], [0, 1]);

    vote(&client, "alice2", &alice(), &answers(&poll, &[(1, 0)])).unwrap();
    vote(&client, "carol", &alice(), &answers(&poll, &[(1, 0)])).unwrap();
    vote(&client, "bob", &bob(), &answers(&poll, &[(1, 0)])).unwrap();
    assert_eq!(poll.server.totals()[0], [3, 1]);
    assert_eq!(poll.server.received_batch_count(), 4);
    assert_eq!(poll.server.voter_list_request_count(), 2);
}

#[test]
fn voting_again_sends_nothing_new() {
    let (poll, file) = (poll(), DatabaseFile::new());
    let same = answers(&poll, &[(1, 1), (3, 2)]);
    for _ in 0..2 {
        vote(&client(&poll, &file), "bob", &bob(), &same).unwrap();
    }
    assert_eq!(poll.server.received_batch_count(), 1);
    assert_eq!(
        poll.server.totals(),
        [vec![0, 1], vec![0, 0, 0], vec![0, 0, 1, 0]]
    );
}

#[test]
fn a_question_left_out_can_be_answered_later() {
    let (poll, file) = (poll(), DatabaseFile::new());
    let client = client(&poll, &file);
    vote(&client, "bob", &bob(), &answers(&poll, &[(1, 1)])).unwrap();
    vote(&client, "bob", &bob(), &answers(&poll, &[(2, 2)])).unwrap();
    assert_eq!(
        poll.server.totals(),
        [vec![0, 1], vec![0, 0, 1], vec![0, 0, 0, 0]]
    );
}

#[test]
fn a_sent_answer_cannot_change() {
    let (poll, file) = (poll(), DatabaseFile::new());
    let client = client(&poll, &file);
    vote(&client, "bob", &bob(), &answers(&poll, &[(1, 1)])).unwrap();
    assert!(matches!(
        vote(&client, "bob", &bob(), &answers(&poll, &[(1, 0)])),
        Err(VotingError::AnswerAlreadySent { question_number: 1 })
    ));
    assert_eq!(poll.server.totals()[0], [0, 1]);
}

#[test]
fn a_vote_whose_reply_was_lost_is_counted_once() {
    let (poll, file) = (poll(), DatabaseFile::new());
    let answers = answers(&poll, &[(1, 1)]);
    poll.server.lose_next_reply();
    assert!(matches!(
        vote(&client(&poll, &file), "bob", &bob(), &answers),
        Err(VotingError::ServerUnreachable)
    ));
    vote(&client(&poll, &file), "bob", &bob(), &answers).unwrap();
    assert_eq!(poll.server.totals()[0], [0, 1]);
    assert_eq!(poll.server.received_batch_count(), 1);
}

#[test]
fn a_name_that_voted_on_another_device_is_told_so() {
    let poll = poll();
    let (first, second) = (DatabaseFile::new(), DatabaseFile::new());
    vote(
        &client(&poll, &first),
        "bob",
        &bob(),
        &answers(&poll, &[(1, 1)]),
    )
    .unwrap();

    let second = client(&poll, &second);
    for _ in 0..2 {
        assert!(matches!(
            vote(&second, "bob", &bob(), &answers(&poll, &[(1, 0)])),
            Err(VotingError::AlreadyVoted)
        ));
    }
    vote(&second, "bob", &bob(), &answers(&poll, &[(2, 1)])).unwrap();
    assert_eq!(
        poll.server.totals(),
        [vec![0, 1], vec![0, 1, 0], vec![0, 0, 0, 0]]
    );
}

#[test]
fn a_vote_that_cannot_count_is_refused_before_it_is_sent() {
    let (poll, file) = (poll(), DatabaseFile::new());
    let client = client(&poll, &file);
    assert!(matches!(
        vote(&client, "bob", &bob(), &poll.round.answers()),
        Err(VotingError::NoAnswers)
    ));
    for name in ["bob", "nobody", "alice.zec"] {
        assert!(matches!(
            vote(&client, name, &alice(), &answers(&poll, &[(1, 1)])),
            Err(VotingError::NameNotOwned)
        ));
    }
    assert_eq!(poll.server.received_batch_count(), 0);
}

#[test]
fn an_ended_round_takes_no_votes() {
    let (poll, file) = (poll_ending_at(1), DatabaseFile::new());
    assert!(matches!(
        vote(
            &client(&poll, &file),
            "bob",
            &bob(),
            &answers(&poll, &[(1, 1)])
        ),
        Err(VotingError::RoundEnded)
    ));
    assert_eq!(poll.server.received_batch_count(), 0);
}

#[test]
fn a_voter_list_that_is_not_the_rounds_stops_the_vote() {
    let round = poll().round;
    let poll = Poll::with_voter_list(round, &example_registrations()[..3]);
    let file = DatabaseFile::new();
    assert!(matches!(
        vote(
            &client(&poll, &file),
            "bob",
            &bob(),
            &answers(&poll, &[(1, 1)])
        ),
        Err(VotingError::VoterListDoesNotMatchRound)
    ));
}

#[test]
fn a_file_from_another_version_is_refused_and_left_alone() {
    let made_by_another = [
        "CREATE TABLE ballot_intent (round_id BLOB)",
        "PRAGMA user_version = 99",
    ];
    for statement in made_by_another {
        let file = DatabaseFile::new();
        let connection = rusqlite::Connection::open(file.path()).unwrap();
        connection.execute_batch(statement).unwrap();
        drop(connection);
        let before = std::fs::read(file.path()).unwrap();
        let opened = VotingClient::open(file.path(), Network::Main, SilentServer);
        assert!(matches!(opened, Err(VotingError::Database(_))));
        assert_eq!(std::fs::read(file.path()).unwrap(), before);
    }
}

/// A hardware device that answers as it is told to.
struct Device {
    wallet: Wallet,
    signatures: Option<Wallet>,
}

impl VoteSigner for Device {
    fn viewing_key(&self) -> crate::backend::orchard::keys::FullViewingKey {
        self.wallet.viewing_key()
    }

    async fn sign(&self, requests: &[SigningRequest]) -> Result<Vec<[u8; 64]>, SigningDeclined> {
        let signer = self.signatures.as_ref().ok_or(SigningDeclined)?;
        Ok(signer.sign_all(requests))
    }
}

#[test]
fn a_hardware_device_signs_through_the_same_call() {
    let (poll, file) = (poll(), DatabaseFile::new());
    let client = client(&poll, &file);
    let answers = answers(&poll, &[(1, 1)]);
    let vote_with = |signatures| {
        let device = Device {
            wallet: bob(),
            signatures,
        };
        block_on(client.vote("bob", &device, &answers))
    };
    assert!(matches!(vote_with(None), Err(VotingError::SigningDeclined)));
    assert!(matches!(
        vote_with(Some(alice())),
        Err(VotingError::WrongSignatures)
    ));
    assert_eq!(poll.server.received_batch_count(), 0);
    vote_with(Some(bob())).unwrap();
    assert_eq!(poll.server.totals()[0], [0, 1]);
}

#[test]
fn nobody_is_asked_to_sign_after_the_round() {
    struct MustNotBeAsked;
    impl VoteSigner for MustNotBeAsked {
        fn viewing_key(&self) -> crate::backend::orchard::keys::FullViewingKey {
            bob().viewing_key()
        }

        async fn sign(&self, _: &[SigningRequest]) -> Result<Vec<[u8; 64]>, SigningDeclined> {
            panic!("the round is over")
        }
    }

    let poll = poll();
    let executor = poll.fresh_executor(&bob());
    executor
        .set_ballot_intents(&choices(&[(1, 1), (2, 0), (3, 3)]))
        .unwrap();
    let already_over = 0;
    assert!(matches!(
        block_on(run_and_sign_until(&executor, &MustNotBeAsked, already_over)),
        Err(VotingError::RoundEnded)
    ));
    assert_eq!(executor.signing_requests().unwrap().len(), 1);
}

/// Never answers.
struct SilentServer;

impl VotingServer for SilentServer {
    async fn voter_list(
        &self,
        _: crate::backend::pasta_curves::pallas::Base,
    ) -> Result<Vec<(String, String)>, ServerUnreachable> {
        std::future::pending().await
    }

    async fn submit_batch(&self, _: &[u8]) -> Result<Submission, ServerUnreachable> {
        std::future::pending().await
    }

    async fn is_counted(
        &self,
        _: crate::backend::pasta_curves::pallas::Base,
        _: crate::backend::pasta_curves::pallas::Base,
    ) -> Result<bool, ServerUnreachable> {
        std::future::pending().await
    }
}

#[test]
fn one_name_cannot_vote_twice_at_the_same_time() {
    let (poll, file) = (poll(), DatabaseFile::new());
    let client = VotingClient::open(file.path(), Network::Main, SilentServer).unwrap();
    let answers = answers(&poll, &[(1, 1)]);
    let (alice, bob) = (alice(), bob());
    let mut context = Context::from_waker(Waker::noop());

    let mut first = Box::pin(client.vote("alice", alice.spending_key(), &answers));
    assert!(first.as_mut().poll(&mut context).is_pending());
    let mut second = Box::pin(client.vote("alice", alice.spending_key(), &answers));
    assert!(matches!(
        second.as_mut().poll(&mut context),
        Readiness::Ready(Err(VotingError::AlreadyVoting))
    ));
    let mut another_name = Box::pin(client.vote("bob", bob.spending_key(), &answers));
    assert!(another_name.as_mut().poll(&mut context).is_pending());

    drop(first);
    let mut after_the_first = Box::pin(client.vote("alice", alice.spending_key(), &answers));
    assert!(after_the_first.as_mut().poll(&mut context).is_pending());
}

#[test]
fn a_vote_can_run_on_another_thread() {
    fn is_send(_: &impl Send) {}
    let (poll, file) = (poll(), DatabaseFile::new());
    let client = client(&poll, &file);
    let (bob, answers) = (bob(), answers(&poll, &[(1, 1)]));
    is_send(&client.vote("bob", bob.spending_key(), &answers));
}

#[test]
fn answers_are_chosen_by_title_and_label() {
    let round = poll().round;
    let chosen = round
        .answers()
        .choose("Pick a logo", "C")
        .and_then(|answers| answers.choose("Fund project X?", "Support"))
        .and_then(|answers| answers.choose("Fund project X?", "Oppose"))
        .unwrap();
    assert_eq!(chosen.choices().collect::<Vec<_>>(), [(1, 1), (3, 2)]);

    assert_eq!(
        round.answers().choose("Fund project Y?", "Support"),
        Err(ChooseError::NotFound("Fund project Y?".into()))
    );
    assert_eq!(
        round.answers().choose("Fund project X?", "Abstain"),
        Err(ChooseError::NotFound("Abstain".into()))
    );
    assert!(round.answers().choose_by_number(4, 0).is_err());
    assert!(round.answers().choose_by_number(1, 2).is_err());
}

#[test]
fn a_repeated_title_or_label_is_not_guessed_at() {
    let question = |title, labels: [&str; 2]| {
        let options = labels.map(|label| VoteOption::new(label, "").unwrap());
        Question::new(title, "", "", options.to_vec()).unwrap()
    };
    let questions = vec![
        question("Same", ["Yes", "No"]),
        question("Same", ["Yes", "No"]),
        question("Other", ["Yes", "Yes"]),
    ];
    let round = Round::new(poll().round.setup().clone(), questions).unwrap();
    assert_eq!(
        round.answers().choose("Same", "Yes"),
        Err(ChooseError::Repeated("Same".into()))
    );
    assert_eq!(
        round.answers().choose("Other", "Yes"),
        Err(ChooseError::Repeated("Yes".into()))
    );
}
