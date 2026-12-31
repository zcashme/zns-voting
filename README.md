# zns-voting

Prove you own a .zcash name anonymously.

Wallets use zns-voting to let name owners vote: one name, one vote, and nobody learns who voted for
what.

> [!WARNING]
> Not audited. Do not use for real votes yet.

## How a vote works

```mermaid
flowchart LR
    L["<b>Address list</b><br/>the address of every<br/>.zcash name at one block"]
    W["<b>Your wallet</b><br/>encrypts your answers,<br/>proves you own an address<br/>on the list, signs"]
    S["<b>Server</b><br/>checks the proof,<br/>refuses a second vote,<br/>adds up encrypted votes"]
    T["<b>Result</b><br/>only the totals<br/>are opened"]
    L --> W -->|"one ballot<br/>per name"| S -->|"round<br/>ends"| T
```

- Each name puts one address on the list, and each entry gets one vote per question.
- Nobody can see which entry voted or what a ballot says.
- The proof shows that you own an address on the list and picked at most one option per question.
- Voting twice with the same entry gives the same code, so the server refuses the second vote.
- Ballots sent together, or from one internet address, still look related.

Read [`circuit/`](circuit/README.md) for the exact rules and what is formally proven.

## Wallet API

| Call | What it does |
|---|---|
| `VotingDb::open` | Opens the file that holds answers and progress |
| `VotingServer` | The trait your wallet implements to reach the voting server |
| `RoundExecutor::new` | Ties one account to one round. Refuses a round unless a key your wallet trusts signed it and its `ea_pk` |
| `set_ballot_intents` | Saves answers and skips. They can change until the first ballot is sent |
| `run` | Does everything it can, then says why it stopped. Safe to call again after a crash |
| `signing_requests` | What to sign, one for each ballot. The spending key stays in your wallet |
| `provide_signatures` | Takes the signatures. Call `run` again to send the ballots |

Pick one backend: `zakura` (default) for the [Zakura](https://github.com/zakura-core/zakura) crates,
or `lrz` for [librustzcash](https://github.com/zcash/librustzcash). The `coinholder` feature (default)
adds Valar's [`zcash_voting`](https://crates.io/crates/zcash_voting), for votes weighed by ZEC.

[`run_a_poll.rs`](examples/run_a_poll.rs) shows every call in order.

## License

[Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
