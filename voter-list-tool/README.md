# voter-list-tool

Makes a round's voter list: the address of every live Zcash name at one block.

```
voter-list-tool <wallet database> <block height> > voter-list.json
```

```json
{
  "snapshot_height": 3711364,
  "snapshot_block_hash": "…",
  "voter_list_root": "…",
  "addresses": ["u1…", "u1…"]
}
```

The first three go into the round. Wallets need `addresses`: an entry's number is its index.

## The wallet database

Any wallet built on `zcash_client_sqlite`, or on Zakura's fork of it, that watches the ZNS
registry's viewing key. The key is public. With zecd, for example:

```
zecd init --ufvk <the registry's viewing key> --birthday 3575820
```

The birthday is 4619162 on testnet. A later one misses the registry's first notes, and every
name with them.

**Let the wallet finish syncing first, memos included.** The tool does not check that it has. It
only reads the file, and never connects to anything.

## Which names are on the list

The names are in notes sent to the registry, in their memos. The tool goes through those notes in
the chain's order, up to and including the given block, and keeps each name's address.

| Rule | |
|---|---|
| A note counts only if the registry authorized it | A claim spends one of the registry's anchors, everything else spends the name's latest note. Anyone can send the registry a note that looks right |
| A released name is off the list | It is back on if it is claimed again |
| An expired name stays until it is released | As in the resolver |
| Entries are sorted by name | So that anyone gets the same root |
| Names that share an address have an entry each | Each name is one vote |
| A name whose address has no Orchard part is left out | It cannot make the proof. The tool prints its name |

## Checking a list

Sync a wallet of your own, run the tool at the same height, and compare the roots.
