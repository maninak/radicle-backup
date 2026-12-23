# The archive format, version 1

This document is the specification: enough for another program, or a person with a shell, to read an archive without this one. [`tests/fixtures`](tests/fixtures/README.md) holds sample archives to test an implementation against.

## Layers

```
<file> = age( zstd( tar( entries ) ) )     when encrypted
<file> =      zstd( tar( entries ) )       when written with --plaintext
```

- **age**: [age](https://age-encryption.org) v1, either an `scrypt` recipient (a passphrase) or one or more `X25519`/`ssh` recipients (`--recipient`). The file begins with the ASCII bytes `age-encryption.org/`, which is how a reader decides whether to decrypt rather than trusting the file name.
- **zstd**: a standard zstd stream. The level is the writer's choice (`rad-backup` writes 10, Grove writes 3), and nothing in the format depends on it.
- **tar**: a GNU tar stream. Entries are regular files only; no directories, symlinks, hardlinks or device nodes are ever written, and a reader must not create any, because a symlink or a device node in a hostile archive is how extraction escapes the directory it was pointed at or reaches into the system. A reader refuses any other entry type, including GNU long-name and PAX records, before reading its body, because such a record is held in memory whole. So each name fits the header's 100-byte name field. Every header carries `uid=0`, `gid=0` and `mtime=0`, so an entry's bytes do not depend on who wrote it or when. The archive as a whole still differs between runs: `manifest.json` carries the creation time, and encryption adds a fresh salt.

Nothing in the format depends on a `rad` version. An archive written next to Radicle 1.10 restores next to Radicle 2.x, because it includes the files and the git objects rather than a serialisation of anyone's internal types.

## Entries

| Path | Mode | Present when |
|---|---|---|
| `keys/radicle` | `0600` | Always. The private key, byte for byte as it was on disk, keeping whatever passphrase it had. |
| `keys/radicle.pub` | `0644` | Always. |
| `config.json` | `0644` | The home had one. |
| `policies.json` | `0644` | Tier `state` or `full`. Seeding and following policies as readable JSON, so a future Radicle whose schema has moved on can still be told what to seed. An archive with no `node/policies.db` has its policies here alone, so restore them from here. |
| `aliases.json` | `0644` | Tier `state` or `full`. Peer aliases this node had learned. |
| `node/policies.db` | `0600` | Tier `state` or `full`, and the file exists. A consistent snapshot, taken through SQLite's online backup API rather than copied. |
| `node/notifications.db` | `0600` | Tier `state` or `full`, and the file exists. |
| `node/node.db` | `0600` | `--with-node-db`. The routing table and address book, which a node otherwise rebuilds from gossip. |
| `repos/<rid>.bundle` | `0600` | The repository was selected. A `git bundle` of every ref, including `refs/namespaces/*`, and HEAD. |
| `repos/<rid>.config` | `0644` | That repository had a git config. A reader must not install it verbatim; see what a reader must not trust. |
| `RESTORE.md` | `0644` | Always. |
| `restore.sh` | `0755` | Always. |
| `manifest.json` | `0644` | Always, and always **last**. |

`<rid>` is the repository identifier without its `rad:` prefix.

Each path appears once, in exactly the form the manifest lists it: `/`-separated parts of printable ASCII other than space, `\`, `:` and `~`, none of them empty, ending in `.`, or a name Windows gives a device (`CON`, `CONIN$`, `CONOUT$`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, in any case, alone or before a `.`), so no platform reads a second spelling of it or opens a device in its place. A reader refuses an archive that holds two paths equal when case is ignored, because a file system that ignores case writes both to one file.

The manifest is written after every other entry, so the digests in it describe what was actually written rather than what was intended. A streaming reader learns the expected digests only at the end: hash as you go, compare at the close.

## `manifest.json`

Keys are camelCase. Unknown keys must be ignored, and unknown values of `tier` and `repoSelection` must parse as "unknown" rather than failing the whole file: a version 1 reader must survive a version 1 writer that learned a new word.

```json
{
  "format": 1,
  "tool": { "name": "rad-backup", "version": "0.7.0" },
  "created": "2026-08-14T16:56:09Z",
  "tier": "state",
  "repoSelection": "private",
  "identity": {
    "did": "did:key:z6Mk<nid>",
    "nodeId": "z6Mk<nid>",
    "alias": "alice",
    "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... radicle",
    "fingerprint": "SHA256:<fingerprint>",
    "keyEncrypted": true
  },
  "source": {
    "host": "workstation",
    "radHome": "/home/alice/.radicle",
    "radVersion": "rad 1.10.1 (71f39fb195068d598d75f7cd606d41a4f8ad4b10)",
    "gitVersion": "git version 2.43.0",
    "os": "linux",
    "retiresKey": false
  },
  "node": { "wasRunning": false, "stoppedByBackup": false },
  "entries": [
    { "path": "keys/radicle", "bytes": 444, "sha256": "f6709082cff5a587..." }
  ],
  "repos": [
    {
      "rid": "rad:z<rid>",
      "name": "notes",
      "visibility": "private",
      "allowed": ["did:key:z6Mk<peer>"],
      "delegate": true,
      "delegates": ["did:key:z6Mk<nid>"],
      "scope": "all",
      "policy": "allow",
      "head": "refs/namespaces/z6Mk<nid>/refs/heads/master",
      "refs": 2,
      "sigrefs": { "z6Mk<nid>": "e1ad198b..." },
      "otherSeeds": 4,
      "bundle": { "path": "repos/z<rid>.bundle", "bytes": 726, "sha256": "ba4048a8..." }
    }
  ],
  "policies": { "seeded": 16, "blockedRepos": 0, "followed": 3, "blockedPeers": 0 },
  "warnings": []
}
```

Fields that carry weight:

- **`entries[].sha256`** is over the entry's bytes as stored, uncompressed and unencrypted. It is the whole of verification: an entry listed but absent, an entry present but unlisted, a length that disagrees or a digest that disagrees are all errors.
- **`repos[].sigrefs`** maps a peer's node id to the object its `refs/rad/sigrefs` pointed at when the archive was taken. Your own node id in it means the repository has signed work of yours, so a reader compares it with the network before anything is signed on top.
- **`repos[].bundle`** is absent when the repository was described but not included, which is how a `state` archive keeps an inventory without the data.
- **`repos[].visibility`** is `public` or `private`, from the repository's identity document; a document with no `visibility` is public, as heartwood reads it. `private` means the open network does not carry it, and `repos[].allowed` lists the peers its owner allowed to hold a copy. That list being empty is what makes a repository unrecoverable without this archive.
- **`identity.keyEncrypted`** says whether the archived key has a passphrase of its own. When it is `false`, the archive's own encryption is the only thing protecting the identity.
- **`node.wasRunning`** records that storage was read while a node could write to it. The databases are still consistent (they are snapshotted, not copied), but a repository fetched during the run may be missing its newest refs.
- **`node.whyRunningIsUnknown`** is present only when the run could not reach the control socket at all, and holds the error it got. `node.wasRunning` is then `true` as a precaution rather than as a reading, because a node wrongly assumed up costs a warning and one wrongly assumed down costs an identity. A reader that repeats `wasRunning` as a sighting must check this key first.

## Reading one manually

```sh
age -d archive.tar.zst.age | zstd -dc | tar -tv        # what is in it
age -d archive.tar.zst.age | zstd -dc | tar -xO manifest.json | jq .

age -d archive.tar.zst.age | zstd -dc | tar -x         # all of it
home=~/radicle-restored                                # a new folder, never a home in use
mkdir "$home" "$home/keys" "$home/node" "$home/storage"
install -m 600 keys/radicle "$home/keys/radicle"
install -m 644 keys/radicle.pub "$home/keys/radicle.pub"
install -m 644 config.json "$home/config.json"
install -m 600 node/policies.db "$home/node/policies.db"

rid=z<rid>
git init --bare "$home/storage/$rid"
git --git-dir "$home/storage/$rid" -c fetch.fsckObjects=true fetch --force repos/$rid.bundle 'refs/*:refs/*'
git --git-dir "$home/storage/$rid" symbolic-ref HEAD "$(jq -r '.repos[]|select(.rid|endswith("'$rid'")).head' manifest.json)"
```

`fetch.fsckObjects` because a bundle is the one part of an archive that nothing else validates, and one can carry a tree entry named `.git` or `..`. Git consults that setting on a bundle only from 2.46; an older one accepts it and checks nothing, so a run that says nothing looks exactly like one that checked. Git also refuses a malformed date or author line in old history. `restore.sh` has the settings that turn those into warnings.

The loop leaves `repos/<rid>.config` alone on purpose; see what a reader must not trust, below. It does not check digests either: compare `sha256sum` output against the manifest manually, or use `rad-backup verify`. Drop `age -d` for a plaintext archive. `restore.sh` inside the archive is this loop, for every repository. Before you start a node on the result, follow step 4 of `RESTORE.md`, and delete the extracted folder when you are done.

## Move codes

`rad backup move --code` encrypts the archive with a random move code in place of a passphrase. The archive is an ordinary age scrypt file whose passphrase is the code exactly as printed, in capitals and with its dashes, so `age -d` opens it given that code.

A code is 7 groups of 5 capital letters, such as `JYYWD-LNRXA-IUUTS-YKVZI-AYHXT-GXGHV-HFIFF`.

- Letters A to Z have the values 0 to 25. Each group is 4 random letters and then a check letter. Groups are numbered 1 to 7.
- The check letter of group p is Luhn mod 26 over `[p - 1, l1, l2, l3, l4]`. From the rightmost value leftwards, double every other value, starting with the rightmost. Replace each doubled value v with `v / 26 + v % 26`, and sum all five. The check is `(26 - sum % 26) % 26`. Because p is in the sum, swapping two whole groups fails the check.
- The passphrase is the 7 groups in capitals joined by `-`, 41 characters.
- A reader may accept any case and any separators, and read `0` as `O` and `1` as `I`. It hands age the 41-character form above.

Scrypt work factor 8 marks an archive encrypted with a move code. There a reader asks for a code and parses what is typed. Text that is not a valid code is still tried as typed, so a passphrase archive written at factor 8 manually opens. At any other factor a reader uses the text as typed. Factors 1 to 7 and 9 are reserved for later code formats. `tests/fixtures/move-code-vectors.json` holds codes and spellings to test a reader against.

## Compatibility rules

How a version 1 archive may change, and what that asks of a reader.

- **`format` is a single integer.** Refuse an archive whose `format` is greater than the one you know, and say so in those words: a newer format may change what an entry means, and a half-understood restore is worse than a refused one.
- **New manifest keys may be added,** and a reader must ignore the ones it does not know. Some narrow what a neighbouring key claims rather than standing alone, so ignoring one errs towards caution: `node.whyRunningIsUnknown` qualifies `node.wasRunning`, and reporting the second without the first calls "nothing could look" a sighting.
- **An absent key means "not known", never `false`.** `source.retiresKey` is `true` only in an archive written by `rad backup move`, which retires the key on the machine it came from, and absent in every archive written before the key existed. The difference is whether another machine may still be running the identity.
- **New entries may be added.** Ignore an entry you do not recognise rather than treating it as corruption; the manifest is what decides whether the archive is complete.
- **Entry paths never change meaning.** If what belongs at `node/policies.db` ever stops being a policy database, it gets a new path and the format version goes up.
- **The plaintext recovery path never goes away.** Any change that would make an archive unreadable without this tool is out of scope.

## What a reader must not trust

Nobody vouches for an archive: it arrives from wherever it was kept. Three of its parts reach a program that acts on them, and each is a way for whoever wrote it to reach the machine restoring it.

- **The manifest's values reach command lines.** `rid`, `head` and every object id in `repos[].sigrefs` are passed to `git` and `rad`, neither of which takes a `--` that fences a value off from its own flags, so a `head` of `-d` is read as a flag. `git symbolic-ref` also stores whatever it is handed, so a `head` of `refs/../../evil` writes a file outside the repository the next time anything updates that ref. Check that a repository id is base58 and that a `head` names a ref (a `refs/` prefix, no empty or dot-leading component, none of the characters git forbids in a refname), and skip the offending value rather than the repository it belongs to.
- **The node id must be the key.** Refuse an archive whose `identity.nodeId` is not the public key it includes. Every check that compares a peer's own refs is asked under that id, and one that names nobody answers "nothing to compare" about everything.
- **A repository config is a list of commands git runs.** `core.pager`, `core.fsmonitor`, `core.sshCommand` and `remote.<name>.url = ext::sh -c ...` are each executed by git during ordinary operations on that repository, so installing `repos/<rid>.config` verbatim hands the archive's author a shell. Copy an allowlist out of it and drop the rest: `user.name` and `user.email` are the whole of what a restore needs, because they are the only two settings in a Radicle storage config a machine cannot work out for itself. Read it with `git config --file <it> --no-includes`, since an `include.path` otherwise pulls in a second config from a path the archive chose, and write each setting through `git config` rather than by copying bytes.
- **A bundle is the one part nothing else validates,** which is what `fetch.fsckObjects` above is for.

## Version history

| Version | Released | Changes |
|---|---|---|
| 1 | 0.1.0 | The format described here. |
| 1 | 0.6.0 | Documented move codes. No format change. |

`rad backup` 0.5.0 and later refuse an entry that is not a regular file, and a name outside the one spelling the format allows. No version of `rad backup` wrote either.
