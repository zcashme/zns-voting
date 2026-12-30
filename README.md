# zns-voting

Anonymous voting for owners of Zcash names. A round has a list of addresses, one entry for each
name. One entry is one vote, anyone can check the result, and nobody learns which entry cast which
vote.

**Not audited. Do not use it for real votes yet.**

## Workspace Crates

| Crate | Folder | Description |
|---|---|---|
| `zns-voting` | `.` | The wallet SDK. A wallet records answers, signs when asked and calls run; the SDK owns every step in between. |
| `zns-voter-list` | `voter-list/` | Turns an ordered list of unified addresses into the voter tree and its root. |
| `voter-list-tool` | `voter-list-tool/` | A command that makes the voter list of every live name at one block, from a wallet database that watches the ZNS registry. |
| `zns-voting-circuit` | `circuit/` | The Halo 2 proof that a vote comes from the owner of an entry on the list, plus rounds, ballots and the one check a voting server runs on them. |

## Architecture

```
zns-voting
├── round_driver ───── runs a round until nothing more can be done, and says why it stopped
├── round_executor ─── does one step: load the list, prove, send, confirm
├── round_plan ─────── reads saved state and says what is left
├── storage ────────── SQLite: answers, proofs, and how far each vote has got
├── voting_server ──── the one connection, as an interface
├── eligibility, vote  finding the wallet's entries; proving and assembling ballots
├── zns-voter-list ─── addresses → tree → root
└── zns-voting-circuit
    ├── name_vote ──── the proof
    ├── poll ───────── a round, its questions, and each question's poll ID
    └── ballot ─────── a ballot's bytes and whether it counts
```

The SDK never fetches a round. The wallet reads and authenticates it and binds it to the session.

## How a vote works

A voter list is the unified address of every live name at one Zcash block, in a fixed order. An
entry's number is its place in the list, counted from 0. Names that share an address have an entry
each, and a vote each. The names themselves are not in the list or the root.

The list's root goes into the round. A vote proves, without showing which entry:

| The proof shows | Rule |
|---|---|
| The address is mine | `pk_d = [CommitIvk(ak, nk, rivk)] g_d` |
| The entry is listed | `Poseidon(label, number, g_d, pk_d)` is under the round's root |
| The nullifier is right | `nullifier = Poseidon(label, nk, poll_id, number)` |
| The signing key is mine | `rk = ak + [alpha] G` |
| The answer is encrypted | each of eight ciphertexts holds 0 or 1 under the round's key |
| At most one option | the eight add up to 0 or 1 |

The answer is encrypted to the round's key, one ciphertext for each option a question can have. The
server adds them up without reading any and only the sums are opened, so nobody sees what a ballot
says or how a question stands before the round ends. The vote is signed under `rk` with the
wallet's spending key. An entry has one nullifier per question, so a second vote on the same
question is refused.

A ballot is one entry's votes in a round: one for every question, the skipped ones included, under
one signature. So a wallet sends one ballot for each of its entries, every ballot of a round looks
the same, and nothing in two ballots shows that they come from the same wallet. How they are sent still can: ballots that arrive together, or from one internet
address, look related. The SDK does not hide that yet.

[`circuit/README.md`](circuit/README.md) has the details, the sizes and what is proven about it.

## Building

```
cargo test --workspace                               every test but the slow ones, on Zakura
cargo test --workspace --no-default-features --features lrz,coinholder
                                                     the same on the standard crates
cargo test --workspace -- --ignored --skip rewrite   the slow ones: every cell, a million voters
cargo run --example run_a_poll --features stand-in-server
cd lean && lake build                                    check the Lean proofs
python3 circuit/tests/mutations/circuit.py               remove each rule in turn; a test must fail
```

There is one mutation script for each part: `circuit`, `round` and `ballot` under
`circuit/tests/mutations/`, `voter_list` under `voter-list/tests/mutations/`, and `wallet` and
`round_session` under `tests/mutations/`.

## Backends

zns-voting builds on either family of Zcash crates, the way `zcash_voting` does. Exactly one of
two features is on:

| Feature | Family | A wallet writes |
|---|---|---|
| `zakura` (default) | The Zakura crates | `zns-voting = "…"` |
| `lrz` | The standard Zcash crates | `zns-voting = { version = "…", default-features = false, features = ["lrz", "coinholder"] }` |

Both on, or neither, is a build error that says what to do. `zakura` is the default because
`zcash_voting`'s is: Cargo merges features, so two different defaults in one wallet would turn
both on.

The circuit's verifying key is the same on both, and a test checks it against one saved
fingerprint. A vote made on one backend is accepted on the other.

Types such as `FullViewingKey` and `Address` are the chosen family's own, re-exported as
`zns_voting::backend::orchard`. A wallet passes in the keys it already has.

## Coinholder voting

Coinholder voting, where a vote weighs as much as the ZEC behind it, is Valar's
[`zcash_voting`](https://crates.io/crates/zcash_voting). It is here unchanged as
`zns_voting::zcash_voting`, on the same backend, so a wallet needs one dependency for both kinds of
vote. The two share no proofs, polls or saved state.

```rust
use zns_voting::{BallotIntent, RoundDriver}; // name votes
use zns_voting::zcash_voting; // coinholder votes: zcash_voting::RoundDriver, and so on
```

It is on by default. A wallet that wants name votes only leaves out the `coinholder` feature:
`default-features = false, features = ["zakura"]`. A wallet that already depends on `zcash_voting`
should do the same, so that it does not end up with two versions of it.

## Wallet API Lifecycle

1. Open the voting database with `VotingDb::open`. Bind the round, its key `ea_pk`, the account's
   viewing key and the voting server to a `RoundExecutor`. The wallet authenticates `ea_pk` as it
   does the round.
2. Record choices and explicit skips with `set_ballot_intents`. An answer applies to every entry
   the wallet owns. Nothing is proven while a question has neither. A ballot holds every answer,
   so answers can change until the first of the wallet's ballots has been handed to the server,
   and none can after that: a skipped question cannot be answered later. A wallet that skips
   every question sends nothing.
3. Call `RoundDriver::run`. It plans from saved state, loads the voter list and checks it against
   the round's root, finds the wallet's entries, proves, and returns a `RoundRunReport`.
4. When the report says `NeedsSignatures`, read `signing_requests`: one for each entry. Sign each
   outside the SDK and hand the signatures to `provide_signatures`, each with its ballot's ID. The
   spending key never enters the SDK. Run again. Each ballot is sent on its own once it is signed.
5. Read the stop reason. `NoWorkLeft` means every vote was counted. The others say what the wallet
   must do: `NeedsBallot`, `NoEligibleEntries`, `ListDoesNotMatchRound`, `RoundEnded`,
   `ChainTerminal`, `ServerUnreachable`, `Cancelled`.

A run can be killed at any point. The next one reads the database and carries on, and no vote is
sent twice.

[`examples/run_a_poll.rs`](examples/run_a_poll.rs) runs a whole round with three wallets.

`RoundPlan::owned_entries` gives the wallet's entries by number and address. A wallet that wants to
show names has to look them up itself.

## What a voting server does

`stand_in_server` is a server that runs in memory, for tests and examples. It is also a precise
description of what a real one must do with a ballot:

1. Decode it with `Ballot::from_bytes`.
2. Refuse it if the round has ended.
3. Call `Ballot::check` with the round and its key. It checks that the ballot has one vote for
   each question, the signature and every proof, and returns every vote's nullifier.
4. Refuse the whole ballot if the round has already counted one of those nullifiers.
5. Record the nullifiers. For each question, add each ciphertext of its own options to that
   option's sum. A ballot counts whole or not at all.
6. When the round ends, open the sums. The stand-in holds the round's whole secret key. A chain
   splits it among its validators.

It also hands out the round's voter list. A wallet rebuilds the root from it and refuses to vote
if it does not match the round. Whether the list matches the registry is for anyone to check, with
any resolver.

## Who trusts whom

| Who | Talks to | Checks |
|---|---|---|
| Wallet | The voting server | The list gives the round's root, and its own addresses are on it |
| Auditor | The voting server and the registry | The list has one entry for every live name at the snapshot block, in the agreed order |
| Vote authority | The registry, once | Builds the list, with each name in it once |

## Dependency Strategy

On `zakura`, the proof, curve and Orchard crates come through
[`voting-crypto-deps`](https://crates.io/crates/voting-crypto-deps), as Valar's circuits take
them, pinned exactly. On `lrz` they are named here directly, and the ones that decide the
circuit's key are pinned exactly. Only `circuit/src/backend.rs` and `circuit/src/backend/` name
either family.

| | `zakura` | `lrz` |
|---|---|---|
| Orchard | `zakura-orchard` 7.0.1-rc.3 | `orchard` 0.17 |
| Proofs | `zakura-halo2-proofs` 7.0.1-rc.3 | `halo2_proofs` 0.4.2 |
| Gadgets | `zakura-halo2-gadgets` 7.0.1-rc.3 | `halo2_gadgets` 0.6.0 |
| Curves | `zakura-pasta-curves` 7.0.1-rc.3 | `pasta_curves` 0.6 |

The circuit adds no gates of its own, and a test pins its verifying key on both.

Also: `zcash_address` 0.15 to read the Orchard part of a listed address, which is the same on
both backends, and `rusqlite` 0.37 with bundled SQLite. Rust 1.97 or newer.

Dependabot checks every dependency weekly. A new `voting-crypto-deps` release arrives as a pull
request, and CI on it shows whether the circuit's key is still the saved one.

## What is not here yet

- A real voting server. Only the stand-in exists.
- The network code behind the `VotingServer` interface.
- The builder of the voter list. This workspace cannot tell a name listed twice from two names at
  one address, so whoever builds the list must put each name in it once.
- A way to list the registry's names as of a past block.
- An outside audit.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
