# radicle-backup

[![Support maninak](https://img.shields.io/badge/Support-Donate-F6C915)](https://maninak.com/donate)

[![version](https://img.shields.io/github/v/release/maninak/radicle-backup?sort=semver&label=version&color=44CC11)](https://github.com/maninak/radicle-backup/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-orange.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-000000.svg?logo=rust&logoColor=white)](./Cargo.toml)
[![Seeds on Radicle](https://stats.radicle.at/repos/rad:zwuwC3UnuVYy2tvG9dd11QCUbA7J.svg)](https://stats.radicle.at/repos/rad:zwuwC3UnuVYy2tvG9dd11QCUbA7J)
[![radicle.tools artifact](https://img.shields.io/badge/radicle.tools-artifact-ff1aff?labelColor=15161c)](https://radicle.tools)

**Back up, restore and move a [Radicle](https://radicle.xyz) identity, node state and repositories. `rad backup`.**

A Radicle key cannot be reissued: lose it and nothing on the network can give back the ability to sign as yourself, push to your own repositories, or govern a repository you are the only delegate of. This tool writes that key, and everything around it that the network cannot restore, into one encrypted file.

```sh
rad backup doctor               # what would you lose right now, and what fixes it
rad backup                      # one encrypted archive of what the network cannot replace
rad backup restore <archive>    # put it all back, here or on another machine
rad backup move <output-path>   # move everything to a new computer
```

Beyond copying files:

- The default archive includes what the network will not hand back and skips what it will: a public repository is on other nodes, a private one is by default nowhere else at all. A default archive is usually KiBs to MiBs. Large private repositories make it bigger.
- Already running borg or restic? `rad backup --stdout` writes the archive to their stdin.
- `restore` compares every restored repository with the network before handing control back, because pushing on top of stale signed refs makes your own peer history diverge for good.
- An archive is `tar` inside `zstd` inside optional `age`, with recovery instructions and a shell script inside it: `tar`, `zstd` and (when encrypted) `age` open it, and `git` and a POSIX shell put it back, without this tool.
- `doctor` reports what would be lost right now and names the command that fixes each failing line.

## Install

Put `rad-backup` on your `PATH` and `rad backup` works too, so you can write every example below either way. It also needs `git` and `rad` on `PATH`. Without `rad`, a backup cannot tell which repositories are private and may leave them out, and `restore` can neither compare anything with the network nor rebuild the lists of issues and patches.

<details>
<summary><b>Debian, Ubuntu and derivatives</b></summary>

```sh
curl -fsSL https://apt.radicle.tools/pubkey.asc | sudo tee /etc/apt/keyrings/radicle-tools.asc > /dev/null &&
echo "deb [signed-by=/etc/apt/keyrings/radicle-tools.asc] https://apt.radicle.tools stable main" | sudo tee /etc/apt/sources.list.d/radicle-tools.list > /dev/null &&
sudo apt update &&
sudo apt install radicle-backup
```

The package also installs `rad-restore`, so `rad restore <archive>` works too. Updates arrive through `apt upgrade` like anything else, and through `unattended-upgrades` if you enable this origin for it (see [Automatic updates](#automatic-updates)).

</details>

<details>
<summary><b>NixOS</b></summary>

```nix
inputs.rad-backup.url = "github:maninak/radicle-backup";
```

`rad-backup.packages.<system>.default` is the tool, with `rad-restore`. To back up a `services.radicle` node on a schedule, see [On NixOS](#on-nixos).

</details>

<details>
<summary><b>Prebuilt binary</b></summary>

```sh
curl -fsSL https://github.com/maninak/radicle-backup/releases/latest/download/rad-backup-x86_64-unknown-linux-musl.tar.gz | tar -xz &&
sudo install -m 755 rad-backup-x86_64-unknown-linux-musl/rad-backup /usr/local/bin/
```

Every release ships `sha256sums.txt` and a signature beside it, and `verify.sh` in the same release checks both. It trusts the `allowed_signers` next to itself, and the copy in the release came from the same place as the binary, so run the one from a Radicle clone:

```sh
rad clone rad:zwuwC3UnuVYy2tvG9dd11QCUbA7J &&
radicle-backup/packaging/release/verify.sh <the directory you downloaded into>
```

</details>

<details>
<summary><b>Windows</b></summary>

Install it on the side where your Radicle CLI is. A backup on the other side finds another Radicle home, and cannot see that your node is running.

If your Radicle CLI is in WSL, open WSL and install `rad-backup` there the way you would on Linux. To keep the archives on a Windows disk, write them there with `rad backup --output /mnt/c/Users/<your name>/Backups`. A [schedule](#running-it-on-a-schedule) there runs only while WSL does, and catches up the next time you open it.

If you built the Radicle CLI for Windows itself, run this in PowerShell. It puts `rad-backup.exe` beside `rad.exe`, which is on your `PATH` already:

```powershell
Invoke-WebRequest https://github.com/maninak/radicle-backup/releases/latest/download/rad-backup-x86_64-pc-windows-msvc.zip -UseBasicParsing -OutFile rad-backup.zip
Expand-Archive rad-backup.zip . -Force
Copy-Item rad-backup-x86_64-pc-windows-msvc\rad-backup.exe (Split-Path (Get-Command rad).Source)
```

The commands are the same as on Linux, except that [`schedule`](#running-it-on-a-schedule) prints a line for you to paste. In PowerShell before 7.4, use `--output` and not `--stdout`, because `>` and `|` damage the archive there.

A key, an archive and the working files can be opened only by your account and by administrators. A USB stick with FAT or exFAT cannot keep a file to one account, and on a network share the file gets the rights of its folder. The run warns you about an archive it writes there, and refuses to put your Radicle home or its working files there.

</details>

<details>
<summary><b>From source</b></summary>

```sh
cargo install --locked radicle-backup
```

The Rust floor is `rust-version` in `Cargo.toml`, and `cargo` says so if yours is older.

</details>

<details>
<summary><b>Tab completion</b></summary>

The Debian package and the Nix flake install completions for bash, fish and zsh already. Everywhere else, run the one line for your shell.

bash:

```sh
rad-backup completions bash | sudo tee /etc/bash_completion.d/rad-backup > /dev/null
```

zsh:

```sh
echo 'command -v compdef rad-backup >/dev/null && source <(rad-backup completions zsh)' >> ~/.zshrc
```

fish:

```sh
rad-backup completions fish > ~/.config/fish/completions/rad-backup.fish
```

Completion fires on `rad-backup <TAB>`, not on `rad backup <TAB>`: `rad` ships no completions of its own, so a shell has nothing to hand the subcommand off to.

</details>

## Usage

```sh
rad backup                              # the default: a state-tier archive in the working directory
rad backup --output ~/backups           # into a directory, named for the identity and the moment
rad backup --tier full                  # ...and every repository that is yours
rad backup --repos all --stop-node      # everything in storage, with the node stopped for it
rad backup --stdout | ssh backup-host 'cat > radicle.tar.zst.age'   # straight to somewhere else
rad backup --keep 7                     # delete this identity's older archives, keep the newest 7

rad backup --dry-run                    # what it would include, and roughly how big, writing nothing
rad backup schedule --output ~/backups  # take one automatically on a systemd user timer

rad backup doctor                       # what you would lose right now
rad backup diff                         # has anything changed since the last archive?
rad backup ls                           # which archives exist, newest first
rad backup show                         # what is inside the newest one, without unpacking it
rad backup verify                       # do its bytes still match what it says they are
rad backup verify --deep <archive>      # ...and does it restore, repositories included
rad backup restore <archive>            # put it back
rad backup move <output-path>           # move this identity to another machine, safely
rad backup move-code                    # the code of the last `move --code` again
rad backup paper                        # a printable recovery sheet, for the drawer
rad backup prune --keep 7               # delete the older ones, keeping the newest 7
```

**`verify` and `show` can be given no archive**, and then act on the newest archive of this identity they can find, saying on stderr which one that was. They look in `RAD_BACKUP_DIR` when it is set, else in the directory the last archive went to, else in the working directory. Naming a path is always allowed and always wins. `restore` is the exception and always wants an explicit path, because restoring the wrong archive is not a mistake to default into.

`doctor`, `diff`, `ls`, `show`, `verify` and `--dry-run` are the read-only verbs: none of them writes to your home, and none of them needs the node stopped. The one exception is standard SQLite behaviour: reading the node's database, as `rad` itself does, can leave a small, harmless helper file beside it.

Every knob that is not a one-off is an environment variable, so a run is configured the way `rad` itself is. They are listed under [Configuration](#configuration).

### Example output

Taking the default archive of a home with four repositories, two of them private:

```
· your node is running. A repository that syncs during the backup may be saved slightly behind.
  for an exact copy, pass --stop-node
· reading your policies and repositories
· archiving the identity
· archiving policies, aliases and inbox state
· bundling 2 repositories

✓ backed up alice. The archive is at:
    ~/backups/alice-z6Mk<nid>-20260814T165609Z.tar.zst.age
  identity: alice (did:key:z6Mk<nid>)
  saved: your key, 2 private repositories (30.7 KiB)
  policies: seed 16 repositories, follow 3 nodes
  opens only with the archive passphrase
  settings: --tier state --repos private

  to check the archive, run:
    rad backup verify ~/backups/alice-z6Mk<nid>-20260814T165609Z.tar.zst.age
```

The two private repositories were saved. The two public ones are on other nodes, so they were left out. A plain-text note is written beside every archive as `<name>.README.txt`, saying what the file is and how to open it, for whoever finds it without this tool.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | It worked, and nothing needs your attention. |
| `1` | It failed. The output says why. |
| `2` | The arguments were wrong. |
| `3` | It ran, but found something you should look at. The output says what. |
| `4` | It refused because going on was unsafe. Nothing was written. |

Script against `rad-backup` itself. For example, `rad-backup diff || rad-backup` takes a backup only when something changed. Before Radicle 1.11, `rad backup` turns every code other than `0` into `1` and adds a line of its own, `✗ Error: rad-backup exited with an error.` That line only means the code was not `0`. From 1.11 on, `rad backup` exits with the same code as `rad-backup`.

## What gets backed up

Three tiers, each a superset of the one above it. The default is `state`.

| Tier | Includes | Size | For |
|---|---|---|---|
| `identity` | Keys and `config.json` | ~1 KiB | The absolute minimum. Everything else can be rebuilt from the network, slowly. |
| `state` *(default)* | ...plus seeding and following policies, aliases, inbox state, an inventory of every repository, and your private repositories | KiBs to MiBs | Daily use. |
| `full` | ...plus every repository that is yours | MiBs to GiBs | Leaving a machine, or being the only copy. |

`--repos` overrides what the tier implies: `none`, `private`, `mine`, `seeded`, `all`.

The archive itself is `tar` inside `zstd` inside optional `age`, and holds:

```
manifest.json                 what is in here, with a sha256 of every entry
keys/radicle                  the private key, byte for byte as it was on disk
keys/radicle.pub              the public key
config.json                   the node config
policies.json                 seeding and following policies, as readable JSON
aliases.json                  the peer aliases this node had learned
node/policies.db              the policy database itself, snapshotted consistently
node/notifications.db         inbox read state
repos/<rid>.bundle            a git bundle holding every ref of a repository
repos/<rid>.config            that repository's git config
RESTORE.md                    how to get all of this back without this tool
restore.sh                    a script that does it, needing only git and a POSIX shell
```

The manifest is written last, after every entry. `verify` reads it both directions: an entry that is listed but missing, and an entry that is present but unlisted, are both reported.

`node.db` (which nodes hold which repositories, and how to reach them) is excluded by default because a node rebuilds it from gossip within minutes; `--with-node-db` includes it. The COB cache is never archived, because it is rebuilt from the repositories that are.

## Encryption

An archive holds your private key, so by default it is encrypted with a passphrase you are asked for:

```sh
rad backup                                   # asks, twice, and never echoes
RAD_BACKUP_PASSPHRASE=... rad backup         # for cron
rad backup --passphrase-file ~/.secret       # the file's contents, minus any trailing newline
```

Or to a key rather than a passphrase, which is what you want when a machine takes its own backups and must not hold anything that can read them:

```sh
rad backup --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
rad backup --recipient "$(cat ~/.ssh/id_ed25519.pub)"     # ssh keys work too
rad backup restore --identity ~/.ssh/id_ed25519 <archive>
```

An ssh key usually has a passphrase of its own, and that is a different secret from the archive's: an archive written to a recipient has no passphrase, and the one you are asked for opens the key. It is asked for at the terminal, or read from a file, or taken from the environment:

```sh
rad backup verify --identity ~/.ssh/id_ed25519 <archive>                        # asks
rad backup verify --identity ~/.ssh/id_ed25519 \
    --identity-passphrase-file ~/.secret <archive>                              # for cron
```

Prefer the file to `RAD_BACKUP_IDENTITY_PASSPHRASE`, which the variable exists for and which anything that can see the process can read; `RAD_BACKUP_IDENTITY_PASSPHRASE_FILE` names the same file as the flag. One passphrase covers every `--identity` given, and age stops at the first key it cannot unlock, so an unattended run should be handed the one key the archive was encrypted to rather than a directory of them.

Keep the passphrase, or the private half of the key, somewhere that does not die with this disk, because no archive opens without it.

`--plaintext` writes an unencrypted archive. It says so loudly, `doctor` fails a check while one is the newest archive, and it exists for the case where the archive is going straight into a store that encrypts it for you (restic, borg, an encrypted disk).

The private key inside keeps whatever protection it already had. If it had no passphrase of its own, the archive's encryption is the only thing standing between a copied file and your identity, and every command that notices says so.

## Restoring

```sh
rad backup restore ~/backups/alice-z6Mk<nid>-20260814T165609Z.tar.zst.age
```

```
· unpacking ~/backups/alice-z6Mk<nid>-20260814T165609Z.tar.zst.age
✓ the archive holds alice (did:key:z6Mk<nid>)
· comparing 2 repositories with the network
  nothing is installed until it finishes. rad waits up to 10 minutes for each answer from a node
  asking z6Mk<nid>
  asking z6Mk<nid>
  asking z6Mk<nid>
  · example-app    fetched from 3 nodes
  · example-tool   fetched from 2 nodes
✓ installed the identity into ~/.radicle
· restoring 2 repositories

✓ restored alice into ~/.radicle
  repositories: 2
  policies: seed 16 repositories, follow 3 nodes

✓ no copy from the nodes in your config has work of yours missing from 2 restored repositories:
    example-app
    example-tool
  only the nodes in your config were asked, and about a private repository only those the archive says may have it, so a newer copy on any other node goes unseen

! if the machine this archive came from still runs its node, stop it before you start yours

· rebuilding the lists of issues and patches of 2 repositories

  to start your node, run:
    rad node start
```

Everything is unpacked into a staging directory first and every digest is checked before a single byte reaches the home, so a truncated or tampered archive cannot leave you with half an identity.

A restore refuses (exit `4`) while the node for that home is running, or when the home already holds a Radicle identity or data. `--force` overwrites the config and the databases. It keeps the key when it is the same one, and any repository that has newer work than the archive. When the home has a different key, the restore asks first and then keeps the old one as `radicle.retired`. The home's `config.json` and policies, and any commits the installed copy lacks, are [kept aside](#commits-kept-aside). To get back into a key whose passphrase you forgot, move `keys/radicle` out of the home first, so that the archive's key and passphrase replace it. When `keys`, `node` or `storage` is a symlink, the restore asks before writing through it, and `--yes` answers yes. `SECURITY.md` explains how links are handled.

[//]: # (The old heading's anchor. Links already sent out still use it.)
<a id="the-fork-hazard-and-what-this-does-about-it"></a>

### Diverged history, and what this does about it

Radicle signs your work in each repository with your key. Say you restore a backup taken before your last push. The restored repository is now behind what other nodes already hold from you. If you commit and push on top of it, you sign a second, conflicting history under your own identity. Starting the node can be enough. Other nodes cannot merge the two.

So before it writes to your home, `restore` clones each archived repository from the nodes your config names and installs the copy that has more. Of those, it asks about a private repository only the delegates and the nodes on its allow list, because any other would learn its id. When each copy has work that the other lacks, it installs the network's and keeps the archive's commits [aside](#commits-kept-aside).

Two things are up to you:

- Name your seeds in `preferredSeeds` in `config.json` before you back up. `restore` asks only the nodes in the archive's config, and `rad` 1.10.3 and later writes none into a new one.
- Stop the node on every other machine that has your key before you restore, because other nodes accept one connection per key.

`restore` exits `3` and names each repository it could not settle, for example because a node gave no answer or there was no node to ask. Do not start the node, write in that repository or announce it until you have checked it:

```
! restored alice into ~/.radicle. Check 1 repository before you start your node.
  repositories: 2
  policies: seed 16 repositories, follow 3 nodes

! 1 repository could not be compared with the network. Do not start your node or write in it yet:
    example-tool  rad:z<rid>
      rad: ✗ Error: timed out reading from control socket
  no answer about example-tool from:
    z6Mk<nid>
  starting your node could split your history for good, if another node has newer work of yours
  to check it, run:
    rad backup restore ~/backups/alice-z6Mk<nid>-20260814T165609Z.tar.zst.age --force
  if a node still gives no answer, see "Checking a repository yourself" in the README
```

#### Checking a repository yourself

If `restore` printed a command, run that first. Its `--force` never puts an older copy over a newer one. If that settles nothing, newer work of yours can be in one of these places:

- **A newer archive.** Restore that one with `--force`.
- **Another machine that ran with this key.** Stop its node, run `rad backup` there and restore that archive here with `--force`.
- **Other nodes:** each of your seeds and each node `restore` named, and for a private repository only those allowed to have it. Step 4 of [`RESTORE.md`](./assets/RESTORE.md#4-before-you-start-the-node-or-write-in-a-repository) shows how to check with one, and what to do with each result.

If none of these applies, the archive is the only copy, and this repository is no reason to keep your node stopped.

If a node in your config is gone for good, check with the others instead. After your last restore, take it out of `preferredSeeds` and `connect` in `config.json`, because each restore puts the archive's config back.

#### Commits kept aside

`restore` puts what it keeps aside in `~/.radicle/kept-by-restore/`: the home's config and policies when the archive's differ, and a git bundle of each copy that has commits the installed one lacks, yours or a peer's. `restore` prints each path. To get your work out of a bundle, fetch it in a working copy and pick what you need:

```sh
git bundle list-heads ~/.radicle/kept-by-restore/<file>.bundle
git fetch ~/.radicle/kept-by-restore/<file>.bundle \
    refs/namespaces/z6Mk<nid>/refs/heads/main:refs/heads/kept
```

#### Stopping a restore

A restore that you stop cleans up after itself. Run it again before you start the node, with `--force` if it had already installed the identity.

#### Without a network

`--no-sync` turns the comparison off, for a machine with no network. When the archive has repositories, the restore then exits `3`, because none of them was checked. Run it again with `--force` and without `--no-sync` when the machine is online, before you start the node or write in a repository.

`--replay-policies` re-applies the seeding and following policies through `rad` instead of copying the policy database, for restoring into a Radicle whose schema has moved past the archived one.

A repository the archive included and this run could not put back is named and costs exit `3`, the same as a repository at risk of diverging: the rest of the restore stands, and the archive is untouched.

### Restoring without this tool

If this program is gone, or does not run where you are:

```sh
age -d alice-....tar.zst.age | zstd -dc | tar -x     # or: zstd -dc ... | tar -x, if plaintext
cat RESTORE.md                                       # the whole procedure, in prose
sh restore.sh ~/.radicle                             # or just run it
```

`restore.sh` needs `git` and a POSIX shell. It uses `jq` when it is installed, to set each restored repository's `HEAD`, and skips that step when it is not. It takes the target home as its argument, falling back to `$RAD_HOME` and then to `$HOME/.radicle`, and refuses to write into a home that already holds a key, repositories, a node database or a config.

It compares nothing with the network, so follow step 4 of `RESTORE.md` before you start the node. Then delete the folder you extracted into, because your private key is in it.

## `doctor`

```
recovery check of /home/alice/.radicle

✓ key passphrase: the key is encrypted with aes256-ctr (bcrypt)
✓ backup: alice-z6Mk<nid>-20260914T031700Z.tar.zst.age in /mnt/backups/radicle was taken today
✓ archive encryption: alice-z6Mk<nid>-20260914T031700Z.tar.zst.age opens only with the passphrase it was encrypted with, and checking it takes 256 MiB of memory
✓ archive location: /mnt/backups/radicle/alice-z6Mk<nid>-20260914T031700Z.tar.zst.age is on a different filesystem from your Radicle data
✗ private repositories: 1 of 3 is in no archive and on no other node
  --> rad backup --repos private
✓ sole delegate: you are the only delegate of 4 repositories: example-app, example-tool, example-docs, example-site
  --> if you lose your key, your backup brings it back. To add a second delegate, after any check your last restore asked for: rad id update --repo <rid> --delegate <did>
✓ public repositories: every one is held by at least one other node
✓ key copies: the last thing rad-backup recorded on this machine was a backup, not a restore
! sync status: your latest changes to 1 repository have reached no other node: example-app
  --> announce them with `rad sync --announce <rid>` after any check your last restore asked for. Keep your backups until another node has them

✗ 7 passed, 1 warning, 1 failed
  each ✗ is a way to lose your identity or your data. The line under it is the fix.
```

The left of each line names what was looked at. The right says what was found. `✓` passed. `!` is a warning. `✗` is a way to lose your identity or your data. `?` could not be checked. `·` was skipped because there is nothing to check yet, such as an archive before your first backup. A `-->` line says what to do about the line above it, usually as a command to run.

`key copies` is the only check about a machine that is not this one, and so it reports a possibility rather than a finding: this tool cannot see the other machine. `archive encryption` is the only one that opens anything, and only far enough to prove the `--identity` key on hand still unwraps the archive.

`doctor --json` prints the same report as structured data, with a `skipped` count beside `unknown`. `doctor` exits `3` when any check fails. It also exits `3` when no check passed or warned. Skipped and unknown checks never change the exit code on their own.

## `diff`

Answers "is the newest archive still current?" without a passphrase and without opening it, by comparing this tool's own record of what it wrote with what is in the home now.

```sh
rad-backup diff || rad-backup      # take a new archive only when something changed
```

It exits `0` when nothing has changed and `3` when something has, or when the last archive is gone, damaged or incomplete. A change is a new or removed repository, new work of yours, and any change to what you seed, follow or block.

If you move each archive away after the run, `diff` cannot find it and asks for a new one every time. With `--stdout` it cannot tell whether the archive arrived, so put `set -o pipefail` in the script that pipes it, and run `rad-backup verify` on the copy now and then.

## Pruning old archives

```sh
rad backup ls                       # every archive of this identity, newest first
rad backup prune --keep 7           # delete the rest, after showing you what goes
rad backup prune --keep 7 --dry-run # ...or just show it
```

`prune` deletes only archives of your identity in that directory. Nothing else in the folder is touched. `rad backup --keep 7` does the same right after each backup.

## Moving to another machine

```sh
rad node stop
rad backup move ~/radicle-move.tar.zst.age
# ...copy the file across...
rad backup restore radicle-move.tar.zst.age      # on the new machine
```

`move` takes a `full` archive, verifies it deeply, and only then retires the key on this machine, renaming it to `keys/radicle.retired` and leaving a note beside it saying why. It is not deleted: a move that goes wrong halfway needs a way back.

The reason it retires anything at all: two nodes running the same key sign conflicting refs for the same peer, and the network sees your identity diverge. `--keep-source` skips the retirement and warns you, in those words.

A move archive also opens in [Grove](https://grove.radicle.tools), even on a phone.

### Moving with a code

```sh
rad backup move --code ~/radicle-move.tar.zst.age
rad backup move-code        # shows the code again, on this machine
```

`--code` encrypts the archive with a random code, so there is no passphrase to make up. When the move finishes, it shows the code as a QR code for Grove to scan, and as letters to type into `rad backup restore`. The code is kept in `keys/move-code.json`, readable only by you. Together with the archive it gives back the identity, so delete both once the other machine runs your node.

## Paper backups

```sh
rad backup paper --output sheet.html      # then open it in a browser and print it
rad backup paper --words --output sheet.html
```

A one-page sheet with your DID, your key's fingerprint, a QR code, and either the key file itself or the 24-word recovery phrase that rebuilds it.

`--words` renders the key as a BIP-39 mnemonic, which survives a bad photocopy and can be typed back by a person who has nothing but the sheet:

```sh
rad backup restore --words
```

The sheet with `--words` on it *is* the key: it is not protected by anything, and anyone holding it is you. Store it the way you store cash. Without `--words` the sheet holds the key file as it is on disk, which is useless to a thief who does not also have your key passphrase, and useless to *you* if you forget it.

## Running it on a schedule

One command sets up a systemd user timer, writes the environment it needs, and turns it on:

```sh
rad backup schedule --output /mnt/backups/radicle --keep 14 \
                    --passphrase-file ~/.config/rad-backup/passphrase

# Or to a key, which needs no passphrase file because nothing has to be unlocked to write:
rad backup schedule --output /mnt/backups/radicle --keep 14 \
                    --recipient "$(cat ~/.ssh/id_ed25519.pub)"

rad backup schedule --status        # is it on, when does it next run, did the last one fail
rad backup schedule --off           # stop, leaving the unit files in place
rad backup schedule --every 'Mon,Thu 04:00'   # any systemd calendar expression
```

It refuses to enable a timer that cannot work. The timer does not see your shell's PATH, so `schedule` saves the full path of `rad` for it. If it cannot find `rad`, it stops and says so. An unattended run has nobody to type a passphrase at, so a passphrase-encrypted schedule needs `--passphrase-file`. When `--output` is on a disk of its own, mount it before you run `schedule`, because only then does a run fail while the disk is missing. A passphrase exported in your shell does not count, because systemd starts the timer with its own environment. One that you set there does count. `--recipient` and `--plaintext` need no passphrase at all. The timer is `Persistent=true`, so a laptop that was asleep at the appointed hour takes its backup when it wakes.

The timer runs only while you are logged in. On a server, run `loginctl enable-linger` once, so that it also runs when you are not.

It writes `~/.config/systemd/user/rad-backup.{service,timer}` and the settings they read in `~/.config/rad-backup/env`. To keep a hand edit to a unit, delete the two marker lines at the top of it; the `env` file has no such escape and is rewritten in full by every run. The package ships the same units under `/usr/lib/systemd/user`, disabled, for anyone who would rather wire it up themselves.

`schedule` does not save `RAD_BACKUP_TEMP_DIR`, and a line you add to `env` is lost on its next run. To set it for the timer, run `systemctl --user edit rad-backup.service` and add these lines. The folder must exist, outside `/tmp` and `/var/tmp`. Working files are not encrypted, so pick a disk that no sync client uploads and that is not a USB stick.

```ini
[Service]
Environment="RAD_BACKUP_TEMP_DIR=<folder>"
```

On Windows, `schedule` creates nothing. Give it `--output` and `--passphrase-file` or `--recipient`, and it prints a PowerShell line that has the Task Scheduler take a backup every day at 3:00. Paste that line into PowerShell. The task runs while you are signed in.

Or with cron, if you prefer:

```sh
# every day at 03:17, keep the newest fortnight
17 3 * * * RAD=$HOME/.radicle/bin/rad RAD_BACKUP_PASSPHRASE_FILE=$HOME/.config/rad-backup/passphrase RAD_BACKUP_DIR=/mnt/backups/radicle RAD_BACKUP_MOUNT=/mnt/backups rad-backup --keep 14 --yes --quiet
```

`RAD_BACKUP_MOUNT` stops a run while no disk is mounted there. Leave it out when the folder is not on a disk of its own.

Point either at a destination that does not die with this disk. A second disk or another machine is the obvious answer, but a directory that a sync client already carries off the machine (MEGA, Dropbox, Drive, Syncthing) counts too, even though it shares a filesystem with your home. `doctor` cannot tell those apart, so it warns when the archive is on the same filesystem and leaves the call to you.

### On NixOS

The flake's NixOS module backs up the node that nixpkgs' `services.radicle` runs. It needs nixpkgs 26.05 or later. Import `rad-backup.nixosModules.default` and set:

```nix
services.radicle.backup = {
  enable = true;
  directory = "/mnt/backups/radicle";
  recipients = [ "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p" ];
};
```

Set exactly one of `recipients`, `passphraseFile` and `plaintext`. By default it backs up the `state` tier daily and keeps 14 archives, and `tier`, `startAt` and `keep` change that. Point `directory` at a folder on the backup disk, not at its mount point, so a missing disk leaves no folder to write into. [docs/nixos.md](docs/nixos.md) has the rest, including how to restore onto such a node.

### Automatic updates

The apt repository is signed and carries an `Origin` of `radicle-tools`, so `unattended-upgrades` can be pointed at it:

```
// /etc/apt/apt.conf.d/51unattended-upgrades-radicle
Unattended-Upgrade::Allowed-Origins {
    "radicle-tools:stable";
};
```

## Configuration

| Variable | Does |
|---|---|
| `RAD_HOME` | The Radicle home to work on. Same meaning as everywhere else in Radicle. `--home` overrides it. |
| `RAD_BACKUP_DIR` | Where archives go when `--output` is not given. |
| `RAD_BACKUP_PASSPHRASE` | The archive passphrase, so cron is not asked for one. |
| `RAD_BACKUP_PASSPHRASE_FILE` | The same, read from a file, which keeps it out of the process table. |
| `RAD_BACKUP_TIER` | The default tier: `identity`, `state` or `full`. |
| `RAD_BACKUP_KEEP` | Keep this many of this identity's archives in the output directory, deleting older ones. |
| `RAD_BACKUP_IDENTITY_PASSPHRASE_FILE` | The passphrase for the `--identity` key, read from a file. |
| `RAD_BACKUP_IDENTITY_PASSPHRASE` | The same, in the environment, which anything that can see the process can read. |
| `RAD_SOCKET` | The control socket to ask about a running node, instead of the home's own. A command that finds a node on it says so by name rather than acting on the home. |
| `RAD_PASSPHRASE` | The *key's* passphrase. `paper --words` reads it to decrypt the key; `restore --words` reads it as the restored key's new passphrase. `restore` and `--stop-node` need it when the key has a passphrase and there is no terminal to ask at. An empty value counts as not set. |
| `RAD` | The `rad` binary to call. |
| `GIT` | The `git` binary to call. |
| `NO_COLOR` | A non-empty value turns off colour, as does `--no-color` and a pipe. |
| `RAD_BACKUP_TEMP_DIR` | Where working files go. Defaults to beside the Radicle home, on a disk that already holds your key. `schedule` does not save it, so [set it for a timer yourself](#running-it-on-a-schedule). |
| `RAD_BACKUP_MOUNT` | The mount point of the backup disk. `schedule` sets it. A run into `RAD_BACKUP_DIR` stops when nothing is mounted there. |
| `XDG_STATE_HOME` | Where this tool remembers what it last wrote. Holds no secrets. |

## What this tool doesn't do

- **It is not a node backup for a public seed.** `--repos all` will happily archive twelve thousand repositories, and you will be happier with `btrfs send`, ZFS snapshots, or [radicle-seed-prune](https://app.radicle.at/nodes/seed.radicle.at/rad:zxvTkxzouwrYFwycnsctrMT3iM2E) and a filesystem-level tool.
- **It does not rotate keys.** Radicle has no key rotation to drive. A compromised key needs a new identity and a delegate change.
- **It does not talk to any service.** No telemetry, no upload, no phone home. Where the archive goes is entirely your business.

## As a library

```toml
[dependencies]
radicle-backup = { version = "0.7", default-features = false }
```

Without default features it has no command line, no SQLite and no file system access, so it builds for `wasm32-unknown-unknown`. A wasm build needs two things from you. One is a randomness source for `getrandom` 0.4. In a browser, depend on it with its `wasm_js` feature. Elsewhere, register a custom source. The other is a clang that targets wasm32 and an `llvm-ar`, for zstd's C. If the defaults cannot do it, name them in `CC_wasm32_unknown_unknown` and `AR_wasm32_unknown_unknown`. `ARCHIVE-FORMAT.md` is the specification, and [`tests/fixtures`](tests/fixtures/README.md) holds sample archives to test another implementation against.

## Development

```sh
just check    # cargo fmt --check, the SECURITY.md audit map, the naming, message, shellcheck and cross-file pin checks, clippy, a non-unix build, the library tested and built for wasm without its `cli` feature, then the tests: what CI runs, in that order
```

The integration suite in `tests/` builds a Radicle home from a fixed mnemonic, takes real archives of it, restores them into a second home and compares the two byte for byte. It needs `git`, and `jq` for the leg that runs the shipped `restore.sh`, which is skipped with a note on a machine without one.

Contributions are welcome as pull requests or as Radicle patches. `CONTRIBUTING.md` has the details, `ARCHIVE-FORMAT.md` specifies the format if you want to write another reader, and `SECURITY.md` says what to do about a vulnerability.

[How to audit this](SECURITY.md#how-to-audit-this) names the files that touch a secret and what each one has to convince a reviewer of.

## Support

If this tool is useful to you:

- 💛 Chip in with a [donation](https://maninak.com/donate).
- 🌱 `rad seed rad:zwuwC3UnuVYy2tvG9dd11QCUbA7J` to keep a copy on the network, and ⭐ star it on [GitHub](https://github.com/maninak/radicle-backup).
- 🗣️ Tell someone who doesn't keep Radicle home backups, or does them manually.

## License

MIT OR Apache-2.0, at your option. Bundle it, fork it, repackage it, vendor it into a distribution.

---

[![A radicle.tools artifact - homegrown apps and tools for Radicle](https://radicle.tools/badge/artifact.svg)](https://radicle.tools)
