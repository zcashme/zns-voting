use zns_voting_circuit::backend::pasta_curves::pallas;
use zns_voting_circuit::poll::{Question, Round, RoundSetup, VoteOption};

pub fn options(labels: &[&str]) -> Vec<VoteOption> {
    labels
        .iter()
        .map(|label| VoteOption::new(label, "").unwrap())
        .collect()
}

pub fn question(title: &str, labels: &[&str]) -> Question {
    Question::new(title, "", "", options(labels)).unwrap()
}

pub fn example_setup(voter_list_root: pallas::Base) -> RoundSetup {
    RoundSetup {
        chain_id: "zns-vote-1".into(),
        creation_height: 1_200,
        snapshot_height: 3_250_000,
        snapshot_block_hash: [0xab; 32],
        voter_list_root,
        end_time: 1_800_000_000,
        title: "December vote".into(),
        description: "Three things to decide".into(),
        discussion_url: "https://forum.example/december".into(),
    }
}

pub fn example_questions() -> Vec<Question> {
    let fund = Question::new(
        "Fund project X?",
        "Pays for one year",
        "https://forum.example/x",
        vec![
            VoteOption::new("Support", "Pay it").unwrap(),
            VoteOption::new("Oppose", "Do not").unwrap(),
        ],
    );
    vec![
        fund.unwrap(),
        question("Adopt the proposal?", &["Support", "Oppose", "Abstain"]),
        question("Pick a logo", &["A", "B", "C", "D"]),
    ]
}

pub fn example_round(voter_list_root: pallas::Base) -> Round {
    Round::new(example_setup(voter_list_root), example_questions()).unwrap()
}
