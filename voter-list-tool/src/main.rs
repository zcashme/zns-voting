use std::{env, error::Error, path::Path, process::ExitCode};

use voter_list_tool::{Error as ListError, Registry, VoterList};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args().skip(1).collect();
    let [wallet, height] = &arguments[..] else {
        return Err("usage: voter-list-tool <wallet database> <block height>".into());
    };
    let (wallet, height) = (Path::new(wallet), height.parse()?);

    // The wallet says which network it is on: it watches one registry or the other.
    let (list, left_out) = match VoterList::from_wallet(wallet, &Registry::MAINNET, height) {
        Err(ListError::RegistryNotWatched) => {
            VoterList::from_wallet(wallet, &Registry::TESTNET, height)?
        }
        list => list?,
    };
    for name in left_out {
        eprintln!("left out {}: {}", name.name, name.reason);
    }
    println!("{}", serde_json::to_string_pretty(&list)?);
    Ok(())
}
