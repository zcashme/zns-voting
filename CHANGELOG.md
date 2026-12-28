# Changelog

## Unreleased

First version. Not audited.

- `zns-voting-circuit`: the name-vote proof, rounds and their poll IDs, ballots and batches, and
  the check a voting server runs on them.
- `zns-voter-list`: the registry snapshot, the voter tree and its root.
- `zns-voting`: the wallet SDK. `VotingClient::vote` casts one name's votes, from answers to
  counted, with saved state in SQLite. A hardware wallet signs through `VoteSigner`. There is a
  stand-in voting server for tests and examples.
- Lean proofs of what the circuit accepts and what that guarantees.
- Two backends, `zakura` (the default, through `voting-crypto-deps`) and `lrz` (Orchard 0.17).
  The circuit's key is the same on both.
- `coinholder` feature, on by default: Valar's `zcash_voting` 5.5.2-rc.9, unchanged, as
  `zns_voting::zcash_voting`.
- `VotingClient` replaces the round session (`RoundDriver`, `RoundExecutor`, `VotingDb` and the
  rest), which is now private. Database files from before this change cannot be opened.
