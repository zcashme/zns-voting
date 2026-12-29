# zns-voting-circuit

Proves that a vote comes from the owner of an entry on the voter list, without saying which one.
An entry is a number and an Orchard address.

## What a proof proves

| Requirement | Rule | Without it |
|---|---|---|
| The address is mine | `pk_d = [CommitIvk(ak, nk, rivk)] g_d` | Anyone votes with any entry |
| The entry is listed | `Poseidon(label, number, g_d, pk_d)` is under `root` | Unlisted entries vote |
| The nullifier is right | `nullifier = Poseidon(label, nk, poll_id, number)` | One entry votes many times |
| The signing key is mine | `rk = ak + [alpha] G` | A viewing key is enough to vote |

Public: `root`, `poll_id`, `nullifier`, `rk`. Everything else stays hidden.

`number` is the entry's place in the list, counted from 0. It tells apart entries that share an
address, so each has its own vote. It is part of the entry under `root`, and the circuit uses the
same value for the nullifier, so a voter can only use a number the list gave them.

`tests/support/requirements.rs` is the same table in plain Rust. The circuit must accept exactly
what it accepts.

## What the caller must check

- `root` and `poll_id` are the real ones for this poll, and `poll_id` belongs to one `root`. An
  entry has another number, and so another nullifier, on another list.
- The voter list is right. Every entry is one vote, and the proof cannot tell whether a voter
  should have it.
- The vote is signed under `rk`. The proof does not cover the answers.
- `nullifier` has not been used before in this poll.

A wallet must pick a fresh random `alpha` for every vote. Reusing one links the votes.

## What the letters are called

| Rule | Code |
|---|---|
| `number` | `entry_number` |
| `ak` | `spend_validating_key` |
| `nk` | `nullifier_deriving_key` |
| `rivk` | `commit_ivk_randomness` |
| `alpha` | `randomizer` |
| `rk` | `randomized_key` |
| `g_d`, `pk_d` | `diversified_base`, `transmission_key` |

## Rounds and ballots

The crate also holds what a wallet and a voting server must agree on byte for byte.

**A round** (`poll`) has a chain ID, the height it was created at, the Zcash snapshot block, the
voter list root, an end time, its text, and 1 to 50 questions with 2 to 8 options each.

```
round ID        = hash with label ZNS_Name_Vote_Rd over every field
poll_id (Q n)   = hash with label ZNS_Name_Vote_Id over (round ID, n)     n starts at 1
```

Each question has its own `poll_id`, so an entry has one nullifier per question.

**A ballot** (`ballot`) is one vote on one question: 4,712 bytes.

| Field | Bytes |
|---|---|
| Round ID | 32 |
| Question number, answer | 4 + 4 |
| Nullifier, `rk` | 32 + 32 |
| Proof | 4,544 |
| Signature | 64 |

A batch is several votes in one round. Every vote in it signs the same message, which covers the
round and every vote's question, answer, nullifier and `rk`, so none can be taken out, added or
moved. A ballot is a batch of one. The signature does not cover the proofs.

`Ballot::check` and `BallotBatch::check` are the whole check a voting server runs. They return the
nullifiers, and refusing one the round has already counted is the server's job.

## Size and speed

| | |
|---|---|
| Proof | 4,544 bytes |
| Public values | 128 bytes |
| Proving | about 175 ms |
| Checking | about 2 ms |
| Circuit | 2,048 rows, 7,530 cells |

Measured with `cargo run --example vote` on an Apple Silicon laptop.

## What is checked

**Tests** (`tests/`)

- `cheating_provers`: every attack names the requirement that stops it, and the circuit agrees
  with the plain-Rust rules on random mixtures of two votes.
- `missing_wires`: parts of two votes are never accepted together. The second vote is Bob's, or
  Alice's own with one hidden value changed, which finds a value that two checks use without a
  wire between them.
- `proof_encoding`: changed, cut and padded proofs are refused.
- `frozen_circuit`: the key, the hashes and one saved vote never change by accident.
- `tests/mutations/circuit.py`: removes each rule and wire in turn. A test must notice every removal.
- `rounds`, `frozen_round`: a round's limits, its ID and each question's `poll_id`.
  `tests/mutations/round.py` removes each of those rules in turn.
- `ballots`, `ballot_batches`, `frozen_ballot`: a ballot's bytes, what its signature covers,
  and every way of cheating with one. `tests/mutations/ballot.py` removes each of those rules in turn.

**Proofs** (`../lean/`, Lean 4)

| File | Holds |
|---|---|
| `Spec.lean` | What a valid vote is: the hashes, the voter tree, the four rules |
| `Circuit.lean` | The model of `src/name_vote/circuit.rs`, and the two theorems about it |
| `Security.lean` | What valid votes guarantee |
| `VoterList.lean` | The `voter-list` crate builds the root the spec defines, checked on real lists from the Rust |

| Theorem | Says |
|---|---|
| `soundness` | The circuit accepts only valid votes |
| `completeness` | An honest vote is always accepted |
| `vote_is_listed` | A valid vote's number and address are an entry of the voter list |
| `same_entry_same_keys` | Every vote for one entry is made with the same keys, so only its owner can vote |
| `one_nullifier_per_entry` | One entry has one nullifier in a poll |
| `same_nullifier_same_number_and_poll` | Different numbers or polls never share a nullifier |
| `builtRoot_eq_treeRoot` | Hashing only the filled slots gives the root of the full tree |

Each holds unless someone finds a Poseidon collision, an entry that hashes to 0, or two keys
with one incoming viewing key (`CommitIvkBreak`), which would break Orchard as well.

The proofs are about a Lean model of the circuit, built from zkSecurity's `clean-orchard` models
of the same gadgets. Limits:

- The model was matched to the Rust by reading both. `Spec.lean` ends with a check that the
  hashes give the same numbers as the Rust.
- `clean-orchard` models `orchard` 0.14, not 0.17, and has no licence. It assumes the size of
  the Pallas curve group and uses `native_decide`.
- Halo 2 itself, and that proofs reveal nothing, are assumed.

## Commands

```
cargo run --example vote                                      make and check one vote
cargo test                                                    everything below except the slow parts
cargo test --test missing_wires -- --ignored                  change each of the 7,530 cells
python3 tests/mutations/circuit.py                                   break every rule and wire on purpose
python3 tests/mutations/round.py                                    break every rule of a round on purpose
python3 tests/mutations/ballot.py                                 break every rule of a ballot on purpose
cd ../lean && lake build                                      check the proofs
cargo test --test frozen_circuit -- --ignored rewrite         accept an intended circuit change
```

A changed circuit has a new key, and the new key refuses every older proof. Never change it once
real votes exist.

Not audited. Do not use it for real votes yet.
