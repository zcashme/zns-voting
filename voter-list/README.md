# zns-voter-list

Turns the registry's names and addresses at one block into the voter tree and its root.

```rust
let snapshot = RegistrySnapshot::new(Network::Main, names_and_addresses)?;
let tree = VoterTree::new(&snapshot)?;
tree.root();          // goes into the round
tree.path("alice");   // what a proof for alice needs
```

## Rules

| Rule | |
|---|---|
| A name appears once | A repeat is an error |
| A name is 1 to 63 characters of `a`–`z` and `0`–`9`, without `.zec` | Anything else is an error |
| Voters are sorted by the letters of their names | The order of the input does not change the root |
| A name with no Orchard address cannot vote | It is left out and reported, and does not stop the list |
| An address for another network is an error | |
| At most 1,048,576 voters | The tree has 20 levels |
| Empty slots are zero | This is the tree the Lean proofs are about |

The name rule is the mint's (`Name::parse` in `zns-mint`). The two must stay the same.

Expired names are left out by whoever takes the snapshot, not here. The crate never touches a
network.

Building the tree for a million voters takes about 70 seconds.
