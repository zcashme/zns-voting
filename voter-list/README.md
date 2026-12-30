# zns-voter-list

Turns an ordered list of unified addresses into the voter tree and its root.

```rust
let tree = VoterTree::new(Network::Main, unified_addresses)?;
tree.root();    // goes into the round
tree.path(5);   // what a proof for entry 5 needs
```

## Rules

| Rule | |
|---|---|
| An entry's number is its place in the list, counted from 0 | Another order gives another root |
| Each entry is one vote | An address can be listed any number of times |
| An address with no Orchard part is an error | So is one that is invalid or for another network. The error says which entry |
| At most 1,048,576 entries | The tree has 20 levels |
| Empty slots are zero | This is the tree the Lean proofs are about |

`zcash_address` decodes the addresses. An expiry date in one is ignored: it is about receiving
payments, not about owning the address.

## What the list's builder must do

This crate knows nothing about names. [`voter-list-tool`](../voter-list-tool/README.md) does, and
builds the list. Whoever builds one must:

- give every live name one entry, and only one. A name listed twice gets two votes, and nothing
  here can notice.
- leave released names out. An expired name stays until the registry releases it.
- use an order that anyone can repeat, such as sorting by name, so that others get the same root.

Building the tree for a million voters takes about 70 seconds.
