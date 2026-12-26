# Changelog

## Unreleased

First version. Not audited.

- `zns-voting-circuit`: the name-vote proof, rounds and their poll IDs, ballots and batches, and
  the check a voting server runs on them.
- `zns-voter-list`: the registry snapshot, the voter tree and its root.
- `zns-voting`: the wallet SDK. A round session that owns every step from answers to counted
  votes, with saved state in SQLite, and a stand-in voting server for tests and examples.
- Lean proofs of what the circuit accepts and what that guarantees.
- Two backends, `zakura` (the default) and `lrz`, taken through `voting-crypto-deps`. The
  circuit's key is the same on both. On `lrz`, Orchard is 0.16.
