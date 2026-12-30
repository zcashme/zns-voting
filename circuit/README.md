# zns-voting-circuit

Proves that a vote comes from the owner of an entry on the voter list, without saying which one,
and that its encrypted answer is for at most one option, without saying which. An entry is a
number and an Orchard address.

## What a proof proves

| Requirement | Rule | Without it |
|---|---|---|
| The address is mine | `pk_d = [CommitIvk(ak, nk, rivk)] g_d` | Anyone votes with any entry |
| The entry is listed | `Poseidon(label, number, g_d, pk_d)` is under `root` | Unlisted entries vote |
| The nullifier is right | `nullifier = Poseidon(label, nk, poll_id, number)` | One entry votes many times |
| The signing key is mine | `rk = ak + [alpha] G` | A viewing key is enough to vote |
| The bits are encrypted | `c1 = [r] G`, `c2 = [bit] G + [r] ea_pk`, each bit is 0 or 1 and no `r` is 0 | A ciphertext adds any number to a total |
| At most one bit is set | the eight bits add up to 0 or 1 | One vote counts for several options |

Public: `root`, `poll_id`, `nullifier`, `rk`, `ea_pk` and the eight ciphertexts. Everything else
stays hidden.

A vote has one ciphertext for each option a question can have: an encrypted 1 for the option it
is for, an encrypted 0 for the others. So every vote looks the same, whatever it is for, and a
vote for no option skips the question. The server adds the ciphertexts of each option and only
the sums are opened, as in Valar's vote-sdk. `G` is Orchard's `SpendAuthG`.

The last two rules share no hidden value with the first four. The proof says who may vote and
what the ciphertexts hold, side by side.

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
- The vote is signed under `rk`.
- `ea_pk` is the round's key. A wallet that encrypts to another key shows its answer to whoever
  made that key.
- Only the ciphertexts of a question's own options are counted. A question with three options
  leaves the last five out.
- `nullifier` has not been used before in this poll.

A wallet must pick a fresh random `alpha` for every vote. Reusing one links the votes. It must
pick a fresh random `r` for every ciphertext and keep none: whoever has `r` can read that bit.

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
| `r` | `randomness` |

The two encryption rules are ported from Valar's `voting-circuits`: `nonzero.rs` is copied, and
`bits_are_encrypted.rs` follows `prove_elgamal_encryptions` step by step. A vote's bit takes the
place of their 30-bit amount.

## Rounds and ballots

The crate also holds what a wallet and a voting server must agree on byte for byte.

**A round** (`poll`) has a chain ID, the height it was created at, the Zcash snapshot block, the
voter list root, an end time, its text, and 1 to 50 questions with 2 to 8 options each.

```
round ID        = hash with label ZNS_Name_Vote_Rd over every field
poll_id (Q n)   = hash with label ZNS_Name_Vote_Id over (round ID, n)     n starts at 1
```

Each question has its own `poll_id`, so an entry has one nullifier per question.

**A ballot** (`ballot`) is one entry's votes in a round: one vote for each question, the round's
first question first. A skipped question has a vote too, for no option, so nobody can tell which
questions an entry skipped. A ballot for a round of three questions is 15,584 bytes.

| Field | Bytes |
|---|---|
| Round ID | 32 |
| `rk` | 32 |
| Each vote: ciphertexts, nullifier, proof | 8 × 64 + 32 + 4,608 |
| Signature | 64 |

The number of votes is not written: the length says it. A ciphertext is `c1` then `c2`, each a
compressed point, as vote-sdk writes one. Neither is the identity.

Every vote is proven with the ballot's one `rk`, so a vote from another ballot does not fit. The
one signature, under `rk`, covers the round, `rk` and every vote's ciphertexts and nullifier in
order. It does not cover the proofs.

`Ballot::check` is the whole check a voting server runs. It refuses a ballot that does not have
exactly one vote for each question. It takes the round's `ea_pk`, which is not part of the round
ID: a chain makes the key after it has created the round. It returns every vote's nullifier.
Refusing the whole ballot if the round has already counted one of them is the server's job.

## Size and speed

| | |
|---|---|
| Proof | 4,608 bytes |
| Public values | 672 bytes |
| Proving | about 60 ms |
| Checking | about 2 ms |
| Circuit | 4,096 rows, 34,772 cells |

The times were measured once, on an Apple Silicon laptop.

## What is checked

**Tests** (`tests/`)

- `cheating_provers`: every attack names the requirement that stops it, and the circuit agrees
  with the plain-Rust rules on random mixtures of two votes.
- `missing_wires`: parts of two votes are never accepted together, within the half that says who
  may vote and within the half that says what the ciphertexts hold. The second vote is Bob's, or
  Alice's own with one hidden value changed, which finds a value that two checks use without a
  wire between them.
- `proof_encoding`: changed, cut and padded proofs are refused.
- `frozen_circuit`: the key, the hashes, one ciphertext and one saved vote never change by
  accident.
- `tests/mutations/circuit.py`: removes each rule and wire in turn. A test must notice every removal.
- `rounds`, `frozen_round`: a round's limits, its ID and each question's `poll_id`.
  `tests/mutations/round.py` removes each of those rules in turn.
- `ballots`, `frozen_ballot`: a ballot's bytes, what its signature covers,
  and every way of cheating with one. `tests/mutations/ballot.py` removes each of those rules in turn.

**Proofs** (`../lean/`, Lean 4)

| File | Holds |
|---|---|
| `Spec.lean` | What a valid encrypted vote is: the hashes, the voter tree, the four rules for who may vote and the two for what a vote holds |
| `Circuit.lean` | The model of `src/name_vote/circuit.rs`, and the two theorems about it |
| `Security.lean` | What valid votes guarantee |
| `VoterList.lean` | The `voter-list` crate builds the root the spec defines, checked on real lists from the Rust |

| Theorem | Says |
|---|---|
| `soundness` | The circuit accepts only valid encrypted votes: each ciphertext encrypts a bit, with randomness that is not zero, and at most one bit is set |
| `completeness` | An honest encrypted vote is always accepted |
| `vote_is_listed` | A valid vote's number and address are an entry of the voter list |
| `same_entry_same_keys` | Every vote for one entry is made with the same keys, so only its owner can vote |
| `one_nullifier_per_entry` | One entry has one nullifier in a poll |
| `same_nullifier_same_number_and_poll` | Different numbers or polls never share a nullifier |
| `ciphertext_hides_one_bit` | One ciphertext encrypts one bit only |
| `builtRoot_eq_treeRoot` | Hashing only the filled slots gives the root of the full tree |

Each holds unless someone finds a Poseidon collision, an entry that hashes to 0, or two keys
with one incoming viewing key (`CommitIvkBreak`), which would break Orchard as well.

The proofs are about a Lean model of the circuit, built from zkSecurity's `clean-orchard` models
of the same gadgets. Limits:

- The model was matched to the Rust by reading both. `Spec.lean` ends with a check that the
  hashes give the same numbers as the Rust. Its ciphertext is checked against vote-sdk's
  `elgamal.EncryptWithRandomness`, with small numbers only.
- `clean-orchard` models `orchard` 0.14, not 0.17, and has no licence. It assumes the size of
  the Pallas curve group and uses `native_decide`.
- Halo 2 itself, and that proofs reveal nothing, are assumed.

## Commands

```
cargo test                                                    everything below except the slow parts
cargo test --test missing_wires -- --ignored                  change each of the 34,772 cells
python3 tests/mutations/circuit.py                                   break every rule and wire on purpose
python3 tests/mutations/round.py                                    break every rule of a round on purpose
python3 tests/mutations/ballot.py                                 break every rule of a ballot on purpose
cd ../lean && lake build                                      check the proofs
cargo test --test frozen_circuit -- --ignored rewrite         accept an intended circuit change
```

A changed circuit has a new key, and the new key refuses every older proof. Never change it once
real votes exist.

Not audited. Do not use it for real votes yet.
