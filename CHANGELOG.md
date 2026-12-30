# Changelog

## Unreleased

First version. Not audited.

- `zns-voting-circuit`: the name-vote proof, rounds and their poll IDs, ballots, and the
  check a voting server runs on them. A ballot is one entry's votes in a round, one for every
  question under one signature. Each answer is encrypted to the round's key: the proof shows it
  is for at most one option, and a server counts by adding ciphertexts, as Valar's vote-sdk does.
- `zns-voter-list`: the voter tree over an ordered list of unified addresses, and its root. An
  entry is told apart by its number, its place in the list. Names are not part of it.
- `voter-list-tool`: makes the voter list of every live name at one block, with its root, from a
  `zcash_client_sqlite` wallet database that watches the ZNS registry.
- `zns-voting`: the wallet SDK. A round session that owns every step from answers to counted
  votes, with saved state in SQLite, and a stand-in voting server for tests and examples.
- Lean proofs of what the circuit accepts and what that guarantees, the rules for encrypted
  votes included.
- Two backends, `zakura` (the default, through `voting-crypto-deps`) and `lrz` (Orchard 0.17).
  The circuit's key is the same on both.
- `coinholder` feature, on by default: Valar's `zcash_voting` 5.5.2-rc.9, unchanged, as
  `zns_voting::zcash_voting`.
- The round session's types are importable straight from `zns_voting`.
