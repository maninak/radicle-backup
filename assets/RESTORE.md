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
[ -f node/policies.db ] && cp node/policies.db "$RAD_HOME/node/policies.db"
[ -f node/notifications.db ] && cp node/notifications.db "$RAD_HOME/node/notifications.db"
[ -f node/node.db ] && cp node/node.db "$RAD_HOME/node/node.db"
```

If that database refuses to open because Radicle has moved on to a newer schema, use `policies.json` instead, which is the same content as text. Every line of it maps to one command:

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

Read that output, then run it.

## 3. Put the repositories back

Each repository is one git bundle holding every ref, every peer's namespace and their signed refs.

```sh
for bundle in repos/*.bundle; do
  rid=$(basename "$bundle" .bundle)
  # `git init` walks through a link at a directory, so a `storage` or a repository name
  # pointed somewhere else builds the repository there instead. This is a separate paste from
  # the block in step 1, so it asks again rather than trusting that you ran that one.
  if [ -L "$RAD_HOME/storage" ] || [ -L "$RAD_HOME/storage/$rid" ]; then
    printf '%s\n' "skipping $rid: it would be restored outside $RAD_HOME" >&2
    continue
  fi
  git init --bare --quiet "$RAD_HOME/storage/$rid"
  # --force because the refs come from the bundle, not from a merge; fsckObjects because
  # nothing else validates a bundle's objects, and one can name a path like `.git` or `..`.
  # git reads that setting on a bundle only from 2.46: on an older one the objects go in
  # unchecked, so check where the archive came from before trusting what it includes.
  git --git-dir "$RAD_HOME/storage/$rid" -c fetch.fsckObjects=true \
    fetch --quiet --force "$PWD/$bundle" 'refs/*:refs/*'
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
done
```

`restore.sh`, next to this file, is the same procedure with error handling, and it additionally refuses a bundle whose name is not a repository id, a `HEAD` that does not name a ref, and a home with a symlink anywhere it writes: the identity, its public key, `config.json`, a node database, one of the `keys`, `node` and `storage` directories, or a repository's own directory inside `storage`. It takes the target home as its argument (`sh restore.sh ~/.radicle`), falling back to `$RAD_HOME` and then `$HOME/.radicle`, and refuses to run against a home that already holds a key.

`rad issue list` and `rad patch list` read a cache that is not in the archive, so they show nothing until you rebuild it. Run `rad cob migrate` once, then this for each restored repository:

```sh
rad issue cache --repo <rid>
rad patch cache --repo <rid>
```

## 4. Before you write anything to a restored repository

Read this part. It is the one way a restore can cost you something.

Your own refs in each repository are signed as a chain. If this archive is older than what the network has, and you commit or push on top of it, you sign a second, conflicting history for yourself. Other nodes see that as a diverged history for your identity, and it does not resolve itself.

So, for every repository you restored and intend to write to:

```sh
rad sync <rid> --fetch     # get what the network has
```

A fetch will not bring your own newer refs back: to a node that already has the repository it is a pull, and a pull ignores your own key. If you suspect this archive is behind, clone the repository into an empty home and look at what the network holds under your peer id before you write. `rad-backup restore` does that comparison for you, from what other nodes have announced. It compares after restoring, not before, so it names every repository where another node holds newer work of yours than this archive, and exits 3. That is a warning to read before you write, not a refusal that stopped anything.

## 5. One node, one key

Never run two nodes with this key at the same time. They will both sign refs, and they will disagree. If the machine this archive came from is still running its node, stop it before you start the restored one.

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
