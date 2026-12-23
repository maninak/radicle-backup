# Restoring this Radicle home manually

This archive was written by `rad-backup` on {{CREATED}}, from `{{RAD_HOME}}` on `{{HOST}}`. It holds the identity `{{ALIAS}}` (`{{DID}}`).

You do not need `rad-backup` to restore it. The archive is a plain tar of plain files, and everything below uses `git` and a POSIX shell. `jq` is used to read `manifest.json` and `policies.json`; where it appears, you can read those files by eye instead. `ssh-keygen` and `sha256sum` appear only in the checks, so the restore itself works without them.

## 1. Put the identity back

```sh
export RAD_HOME="${RAD_HOME:-$HOME/.radicle}"

# Overwriting a key ends whatever identity it belongs to, so the copy happens only when
# there is nothing to overwrite. `-L` as well as `-e`, because a dangling symlink at the
# key's name is not a file and `cp` follows it. And the three directories the steps below
# fill, because `mkdir -p` and `git init` walk through a link at a directory without a word,
# and the key, the databases and the repositories then end up wherever it points, under
# whatever permissions were already there. Paste this whole block: a warning on its own would
# not stop the lines below it from running.
if [ -e "$RAD_HOME/keys/radicle" ] || [ -L "$RAD_HOME/keys/radicle" ]; then
  echo "a key is already there; move it aside, or point RAD_HOME somewhere empty" >&2
elif [ -L "$RAD_HOME/keys" ] || [ -L "$RAD_HOME/node" ] || [ -L "$RAD_HOME/storage" ]; then
  printf '%s\n' "a directory this restore fills is a symlink, so the steps below would write outside $RAD_HOME; move it aside first" >&2
# A home without its key still holds repositories and policies, and the steps below would write
# older ones over them.
elif [ -e "$RAD_HOME/config.json" ] || [ -n "$(ls -A "$RAD_HOME/storage" "$RAD_HOME/node" 2>/dev/null | grep -v ':$')" ] || ls "$RAD_HOME/keys" 2>/dev/null | grep -q '^radicle\.retired'; then
  printf '%s\n' "$RAD_HOME is not empty, and the steps below would write over what is there. Point RAD_HOME at a new folder" >&2
else
  mkdir -p "$RAD_HOME/keys" "$RAD_HOME/node"

  # The umask so the key is never briefly world-readable, and the chmod because a umask
  # applies only when cp creates the file: over an existing 0644 file it does nothing.
  (umask 077 && cp keys/radicle "$RAD_HOME/keys/radicle")
  chmod 600 "$RAD_HOME/keys/radicle"
  cp keys/radicle.pub "$RAD_HOME/keys/radicle.pub"
  chmod 644 "$RAD_HOME/keys/radicle.pub"

  # config.json is absent when the home never had one, whatever the tier.
  [ -f config.json ] && cp config.json "$RAD_HOME/config.json"
fi
```

That is the whole identity. The key file is still protected by whatever passphrase it had when the archive was made.

Check that it is the right one:

```sh
ssh-keygen -l -f "$RAD_HOME/keys/radicle.pub"
# expect: {{FINGERPRINT}}
```

## 2. Put the policies back

`policies.db` holds every repository you seed, every peer you follow, and everything you blocked.

```sh
# All three are absent from an identity-tier archive, and node.db was only ever
# included if the archive was taken with --with-node-db, hence the guards.
if [ -L "$RAD_HOME/node" ] || [ -n "$(ls -A "$RAD_HOME/node" 2>&1)" ]; then
  printf '%s\n' "$RAD_HOME/node is not the empty folder step 1 made, so nothing was copied over it" >&2
else
  [ -f node/policies.db ] && cp node/policies.db "$RAD_HOME/node/policies.db"
  [ -f node/notifications.db ] && cp node/notifications.db "$RAD_HOME/node/notifications.db"
  [ -f node/node.db ] && cp node/node.db "$RAD_HOME/node/node.db"
fi
```

If the archive has no `node/policies.db`, or that database refuses to open because Radicle has moved on to a newer schema, use `policies.json` instead, which is the same content as text. Every line of it maps to one command:

```sh
# `@sh` on every value, because these lines print commands you are about to run and the
# values come out of the archive: unquoted, a repository id reading `x; curl ... | sh` is a
# second command on a line that otherwise looks ordinary. Quoted, the worst an archive can
# do is hand `rad` a name it rejects.
# seeded repositories
jq -r '.seeding[] | select(.policy=="allow") | "rad seed \(.rid|@sh) --scope \(.scope|@sh)"' policies.json
# blocked repositories
jq -r '.seeding[] | select(.policy=="block") | "rad block \(.rid|@sh)"' policies.json
# followed peers
jq -r '.following[] | select(.policy=="allow") | "rad follow \(.nid|@sh)"' policies.json
# blocked peers
jq -r '.following[] | select(.policy=="block") | "rad block \(.nid|@sh)"' policies.json
```

Read that output, then run it. In a home whose node has never started, `rad seed` can print an error after it saved the policy. `rad seed` with nothing after it lists what was saved.

## 3. Put the repositories back

Each repository is one git bundle holding every ref, every peer's namespace and their signed refs.

```sh
# `fsckObjects` because nothing else validates a bundle's objects, and one can name a path like
# `.git` or `..`. Old imported history carries the faults named here and no git acts on them,
# so they only warn. git reads these settings on a bundle only from 2.46: on an older one the
# objects go in unchecked, so check where the archive came from before trusting what it holds.
set -- -c fetch.fsckObjects=true
for id in badDate badDateOverflow badEmail badName badTimezone missingEmail \
  missingNameBeforeEmail missingSpaceBeforeDate missingSpaceBeforeEmail multipleAuthors \
  zeroPaddedDate zeroPaddedFilemode; do
  set -- "$@" -c "fetch.fsck.$id=warn"
done
# Unpacking a bundle over a repository you already have rewinds it to the day of the archive.
if [ -n "$(ls -A "$RAD_HOME/storage" 2>/dev/null)" ]; then
  printf '%s\n' "$RAD_HOME/storage is not empty, so nothing was restored into it. Point RAD_HOME at a new folder and start again at step 1" >&2
else for bundle in repos/*.bundle; do
  rid=$(basename "$bundle" .bundle)
  # `git init` walks through a link at a directory, so a `storage` or a repository name
  # pointed somewhere else builds the repository there instead. This is a separate paste from
  # the block in step 1, so it asks again rather than trusting that you ran that one.
  if [ -L "$RAD_HOME/storage" ] || [ -L "$RAD_HOME/storage/$rid" ]; then
    printf '%s\n' "skipping $rid: it would be restored outside $RAD_HOME" >&2
    continue
  fi
  # --force because the refs come from the bundle, not from a merge.
  if ! git init --bare --quiet "$RAD_HOME/storage/$rid" ||
    ! git --git-dir "$RAD_HOME/storage/$rid" "$@" fetch --quiet --force "$PWD/$bundle" 'refs/*:refs/*'; then
    printf '%s\n' "$rid could not be restored, and git says why above" >&2
    rm -rf "$RAD_HOME/storage/$rid"
    continue
  fi
  # Only the name and DID, and asked for by name: this file is where git looks for
  # `core.pager` and `remote.<name>.url = ext::sh -c ...`, whose values it RUNS, and an
  # archive is a file somebody handed you. `git init` above wrote everything else itself.
  # `--no-includes` so an `include.path` in it cannot pull in a config from a path the
  # archive chose; the empty check because git reads a bare key as true and prints nothing,
  # and a name set to the empty string is worse than the name that did not come back.
  for key in user.email user.name; do
    value=$(git config --no-includes --file "repos/$rid.config" --get "$key" 2>/dev/null) || continue
    [ -n "$value" ] && git --git-dir "$RAD_HOME/storage/$rid" config "$key" "$value"
  done
  head=$(jq -r --arg rid "rad:$rid" '.repos[] | select(.rid==$rid) | .head // empty' manifest.json)
  # Two values out of the manifest reach a command line here, `$rid` and `$head`, and these
  # lines check neither. `symbolic-ref` takes no `--` and stores what it is handed, so a
  # manifest saying `-d` reaches git as a flag and one saying `refs/../../evil` writes outside
  # the repository. That is fine for an archive you took yourself and not for one somebody
  # handed you: for that, run `restore.sh` beside this file, which refuses both.
  [ -n "$head" ] && git --git-dir "$RAD_HOME/storage/$rid" symbolic-ref HEAD "$head"
done; fi
```

`restore.sh`, next to this file, is the same procedure with error handling, and it additionally refuses a bundle whose name is not a repository id, a `HEAD` that does not name a ref, and a home with a symlink anywhere it writes: the identity, its public key, `config.json`, a node database, one of the `keys`, `node` and `storage` directories, or a repository's own directory inside `storage`. It takes the target home as its argument (`sh restore.sh ~/.radicle`), falling back to `$RAD_HOME` and then `$HOME/.radicle`, and refuses to write into a home that already holds a key, repositories, a node database or a config. It carries on past a repository git refuses, names it at the end and exits `3`.

`rad issue list` and `rad patch list` read a cache that is not in the archive, so they show nothing until you rebuild it. Run `rad cob migrate` once, then this for each restored repository:

```sh
rad issue cache --repo <rid>
rad patch cache --repo <rid>
```

## 4. Before you start the node or write in a repository

Read this part. It is the one way a restore can cost you something.

Your work in each repository is signed as a chain. If the network has newer work of yours than this archive, a commit or a push on the restored copy signs a second chain, and so can the node just by starting. Other nodes refuse the second chain, and nothing can join the two again. `rad sync <rid> --fetch` does not help, because a fetch into a repository you already have never updates your own work.

So clone each repository into a new, empty home first and compare. Ask one seed at a time, with a node that can connect to no other, because a node also fetches by itself and then nothing says whose copy you have. No other node with this key may run while you do, so stop the node of the restored home too, or the service that runs it. If you have `rad-backup`, its `restore` does all of this for you with the nodes in your config, and for a private repository only with those the archive says may have it, so a newer copy on any other node goes unseen. It lists the nodes that announce your repositories and were not asked, and you can check with them here.

This step needs `rad` 1.8.0 or newer, which `rad --version` shows. An older one cannot tell when a node hands over an old copy of your work as the newest, so no result from it proves anything. Update `rad` first.

Put the home you restored in the first line, and one entry of `preferredSeeds` from its `config.json` in the second. If your config names no node, use the address of a seed you pushed to (Radicle's own are `z6MkrLMMsiPWUcNPHcRajuMi9mDfYckSoJyPwwnknocNYPm7@iris.radicle.network:8776` and `z6Mkmqogy2qEM2ummccUthFEaaHvyYmYBYh3dbe9W4ebScxo@rosa.radicle.network:8776`), and add your seeds to `preferredSeeds` before the next backup, because `rad-backup restore` asks only the nodes in the archive's config. Without `jq`, copy `config.json` to `$check` and change those five settings in the copy yourself.

```sh
export RAD_HOME="${RAD_HOME:-$HOME/.radicle}"
node=z6Mk<nid>@<host>:<port>
rad node stop
check=$(mktemp -d)
mkdir "$check/keys" "$check/node" "$check/storage"
cp -p "$RAD_HOME/keys/radicle" "$RAD_HOME/keys/radicle.pub" "$check/keys/"
jq --arg node "$node" '.preferredSeeds = [$node] | .node.connect = [$node]
  | .node.peers = {"type": "static"} | .node.listen = []
  | .node.limits.connection.outbound = 1' "$RAD_HOME/config.json" > "$check/config.json"
RAD_HOME="$check" rad node start
# Repeat this one until it shows a tick beside that seed. It can take two minutes.
RAD_HOME="$check" rad node status
```

To check with a node that is not in `config.json`, you need its address. While the seed above has its tick, run `RAD_HOME="$check" rad node connect z6Mk<nid>` with the ID of the other node. It fails, because this node may connect to one only, and the error shows the address. If it shows none, ask whoever runs that node. Then start this step again with `z6Mk<nid>@<address>` in the second line.

Then, for each repository, with its id in the first line. Do this for a private repository only with a node that is its delegate or on its allow list, because any other would learn its id. `rad inspect "rad:$z" --identity` shows both lists. If they name only you, there is no node to ask. The archive is then the only copy, unless you have a newer archive, another machine ran with this key, or you shared the repository or made it public after the backup.

```sh
z=z<rid> seed=${node%%@*}
theirs="$check/storage/$z" ours="$RAD_HOME/storage/$z"
RAD_HOME="$check" rad seed "rad:$z" --scope all --no-fetch
rm -rf "$theirs"
RAD_HOME="$check" rad sync "rad:$z" --fetch --seed "$seed" --timeout 10m | tee "$check/said"
connected=$(RAD_HOME="$check" rad node status | grep '│.*✓' | grep -o 'z6Mk[A-Za-z0-9]*')
nid=$(RAD_HOME="$check" rad node status --only nid)
mine="refs/namespaces/$nid/refs/rad/sigrefs"
net=$(git --git-dir "$theirs" rev-parse --verify --quiet "$mine" 2>/dev/null)
own=$(git --git-dir "$ours" rev-parse --verify --quiet "$mine")
if [ ! -d "$ours" ]; then
  echo "$ours does not exist. Set RAD_HOME to the home you restored and start this step again"
elif [ -z "$nid" ] || [ "$connected" != "$seed" ] || [ ! -d "$theirs" ] ||
  ! grep -q "Fetched from $seed" "$check/said"; then
  echo "NOTHING was compared"
elif [ -z "$net" ] || git --git-dir "$ours" merge-base --is-ancestor "$net" "$own" 2>/dev/null; then
  echo "KEEP the restored copy"
elif [ -z "$own" ] || git --git-dir "$theirs" merge-base --is-ancestor "$own" "$net" 2>/dev/null; then
  echo "SWAP in the network's copy"
else
  echo "SPLIT"
fi
```

- **KEEP.** The restored copy has all the work of yours that the network's copy has. Change nothing.
- **SWAP.** The network has newer work of yours. Move the restored copy out of the way with `mv "$ours" "$RAD_HOME/$z.replaced-$(date +%s)"`, then put the clone in its place with `mv "$theirs" "$ours"`. Then run `rad issue cache --repo "rad:$z"` and `rad patch cache --repo "rad:$z"`, because the lists of issues and patches still show the old copy.
- **SPLIT.** Each copy has work of yours that the other lacks. Swap them as above, because other nodes refuse the restored one. The folder you moved still has every commit of the copy you replaced.
- **NOTHING.** The seed did not hand it over. Check that it is the only node with a tick in `RAD_HOME="$check" rad node status`, then run this block again. When another node has a tick, stop this one as below and start this step again. If the error for that seed says `fetch handshake (connection reset)`, it most likely does not have the repository. Any other error, `peer disconnected` included, means it may have it, so do not start the node until that seed answers.

If your config names no node, `rad-backup` could not name the other nodes that have your repositories. While the seed has its tick, run `RAD_HOME="$check" rad node routing --rid "rad:$z"`, and check with every other node it lists.

If you reached each of your seeds and each node that `rad-backup` or `rad node routing` named, and none has the repository, the archive is the only copy, and you can use it as it is.

When a seed is compared, stop the node and delete its folder, because your private key is in it. One seed may be behind another, so then start this step again with the next one:

```sh
RAD_HOME="$check" rad node stop
rm -rf "$check"
```

## 5. One node, one key

Never run two nodes with this key at the same time. They will both sign refs, and they will disagree. If the machine this archive came from is still running its node, stop it before you start the restored one.

## 6. Delete the extracted folder

The folder you extracted this archive into holds your private key and everything else in the archive, without the archive's encryption. Delete the folder when the restored home works. Keep the archive.

## What is in here

| Path | What it is |
|---|---|
| `manifest.json` | What this archive holds, and the SHA-256 of every entry |
| `keys/radicle` | The private key. The only irreplaceable thing here |
| `keys/radicle.pub` | The public key |
| `config.json` | Alias, preferred seeds, connect list, limits |
| `policies.json` | Seeds, follows and blocks as text |
| `node/policies.db` | The same, as the database Radicle reads |
| `node/notifications.db` | Inbox read state |
| `aliases.json` | The names peers announced for themselves |
| `repos/*.bundle` | One git bundle per repository, all refs included |
| `repos/*.config` | Each repository's git config |
| `node/node.db` | Routing table and address book, only if it was asked for |

Verify any entry against the manifest:

```sh
sha256sum keys/radicle
jq -r '.entries[] | select(.path=="keys/radicle") | .sha256' manifest.json
```
