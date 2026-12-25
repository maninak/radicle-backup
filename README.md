# radicle-backup

[![Support maninak](https://img.shields.io/badge/Support-Donate-F6C915)](https://maninak.com/donate)

[![version](https://img.shields.io/github/v/release/maninak/radicle-backup?sort=semver&label=version&color=44CC11)](https://github.com/maninak/radicle-backup/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-orange.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-000000.svg?logo=rust&logoColor=white)](./Cargo.toml)
[![Seeds on Radicle](https://stats.radicle.at/repos/rad:zwuwC3UnuVYy2tvG9dd11QCUbA7J.svg)](https://stats.radicle.at/repos/rad:zwuwC3UnuVYy2tvG9dd11QCUbA7J)
[![radicle.tools artifact](https://img.shields.io/badge/radicle.tools-artifact-ff1aff?labelColor=15161c)](https://radicle.tools)

**Back up, restore and move a [Radicle](https://radicle.xyz) identity, node state and repositories. `rad backup`.**

A Radicle key cannot be reissued. If you lose it, nothing on the network can give back the ability to sign as yourself, push to your own repositories, or govern a repository you are the only delegate of. This tool writes that key, and everything around it that the network cannot restore, into one encrypted file.

```sh
rad backup doctor               # what would you lose right now, and what fixes it
rad backup                      # one encrypted archive of what the network cannot replace
rad backup restore <archive>    # put it all back, here or on another machine
rad backup move <output-path>   # move everything to a new computer
```

- The default archive holds what the network cannot give back, such as your key, your settings and your private repositories, which by default are on no other node. It leaves out public ones, which other nodes normally have. `rad backup doctor` warns about any your node has seen on no other node.
- If you already run borg or restic, `rad backup --stdout` writes the archive to their stdin.
- `restore` compares every restored repository with the network before handing control back, because pushing from an old copy makes your sigrefs, the signed list of what you publish, diverge for good.
- An archive is `tar` inside `zstd` inside optional `age`, with recovery instructions and a shell script inside it, so you can restore it without this tool.

## Install

Put `rad-backup` on your `PATH` and `rad backup` works too. It also needs `git` and `rad` on `PATH`, and `radicle-node` for `restore` to compare with the network. Without `rad`, a backup may leave out private repositories, and `restore` can neither compare anything with the network nor rebuild the lists of issues and patches.

<details>
<summary><b>Debian, Ubuntu and derivatives</b></summary>

```sh
curl -fsSL https://apt.radicle.tools/pubkey.asc | sudo tee /etc/apt/keyrings/radicle-tools.asc > /dev/null &&
echo "deb [signed-by=/etc/apt/keyrings/radicle-tools.asc] https://apt.radicle.tools stable main" | sudo tee /etc/apt/sources.list.d/radicle-tools.list > /dev/null &&
sudo apt update &&
sudo apt install radicle-backup
```

The package also installs `rad-restore`, so `rad restore <archive>` works too. Updates arrive through `apt upgrade`. To get them through `unattended-upgrades`, allow the origin:

```
// /etc/apt/apt.conf.d/51unattended-upgrades-radicle
Unattended-Upgrade::Allowed-Origins {
    "radicle-tools:stable";
};
```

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

Every release has signed checksums. To check a download, put it in one folder with `sha256sums.txt` and `sha256sums.txt.sig` from the [release page](https://github.com/maninak/radicle-backup/releases/latest). Then run `verify.sh` from a Radicle clone, because the copy in the release came from the same place as the binary:

```sh
rad clone rad:zwuwC3UnuVYy2tvG9dd11QCUbA7J &&
radicle-backup/packaging/release/verify.sh <the directory you downloaded into>
```

</details>

<details>
<summary><b>Windows</b></summary>

Install it on the side where your Radicle CLI is. From the other side it cannot see whether your node is running.

**In WSL**, install it as on Linux. To keep archives on a Windows disk, use `--output /mnt/c/Users/<your name>/Backups`. WSL is usually on that same disk, so keep a copy elsewhere too, even if `doctor` finds nothing wrong. A [schedule](#running-it-on-a-schedule) there runs only while WSL does, and catches up the next time you open it.

**On Windows itself**, run this in PowerShell. It puts `rad-backup.exe` beside your `rad.exe`:

```powershell
Invoke-WebRequest https://github.com/maninak/radicle-backup/releases/latest/download/rad-backup-x86_64-pc-windows-msvc.zip -UseBasicParsing -OutFile rad-backup.zip
Expand-Archive rad-backup.zip . -Force
Copy-Item rad-backup-x86_64-pc-windows-msvc\rad-backup.exe (Split-Path (Get-Command rad).Source)
```

- Before you build `rad` and `radicle-node`, set their version, for example `$env:RADICLE_VERSION = "1.10.3"`. Without it, `restore` compares nothing with the network.
- In PowerShell before 7.4, use `--output` and not `--stdout`, because `>` and `|` damage the archive.
- `rad-backup` does not restore to a network share or to a USB stick with FAT or exFAT, because other accounts could open your key there. To back up a home that is already on one, pass `--temp-dir` with a folder on a local disk.

</details>

<details>
<summary><b>From source</b></summary>

```sh
cargo install --locked radicle-backup
```

</details>

<details>
<summary><b>Tab completion</b></summary>

The Debian package and the Nix flake install completions already. Everywhere else, run the line for your shell.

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

Completion fires on `rad-backup <TAB>`, not on `rad backup <TAB>`.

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
# take one automatically on a systemd user timer, with the passphrase in a file
rad backup schedule --output ~/backups --passphrase-file ~/.secret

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

`verify` and `show` without an archive use the newest one of this identity, in `RAD_BACKUP_DIR` when it is set, else in the directory the last archive went to, else in the working directory. `restore` always wants an explicit path.

`doctor`, `diff`, `ls`, `show`, `verify` and `--dry-run` change none of your data, and none of them needs the node stopped.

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

The two private repositories were saved. The two public ones are on other nodes, so they were left out.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | It worked, and nothing needs your attention. |
| `1` | It failed. The output says why. |
| `2` | The arguments were wrong. |
| `3` | It ran, but found something you should look at. The output says what. |
| `4` | It refused because going on was unsafe. Nothing was written. |

In scripts, call `rad-backup`. Before Radicle 1.11, `rad backup` turns every code other than `0` into `1` and adds `✗ Error: rad-backup exited with an error.`, which only means the code was not `0`.

## What gets backed up

Three tiers, each a superset of the one above it. The default is `state`.

| Tier | Includes | Size | For |
|---|---|---|---|
| `identity` | Keys and `config.json` | ~1 KiB | The absolute minimum. |
| `state` *(default)* | ...plus seeding and following policies, aliases, inbox state, an inventory of every repository, and your private repositories | KiBs to MiBs | Daily use. |
| `full` | ...plus every repository that is yours | MiBs to GiBs | Leaving a machine, or being the only copy. |

`--repos` overrides what the tier implies: `none`, `private`, `mine`, `seeded`, `all`.

`node.db`, the record of known nodes, is left out because a node rebuilds it within minutes. `--with-node-db` includes it. [`ARCHIVE-FORMAT.md`](ARCHIVE-FORMAT.md) lists every file in an archive, and the `<name>.README.txt` beside each archive says how to open it.

## Encryption

An archive holds your private key, so by default it is encrypted with a passphrase you are asked for:

```sh
rad backup                                   # asks, twice, and never echoes
RAD_BACKUP_PASSPHRASE=... rad backup         # for cron
rad backup --passphrase-file ~/.secret       # the file's contents, minus any trailing newline
```

Or to a key, for a machine that takes its own backups and must not hold anything that can read them:

```sh
rad backup --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
rad backup --recipient "$(cat ~/.ssh/id_ed25519.pub)"     # ssh keys work too
rad backup restore --identity ~/.ssh/id_ed25519 <archive>
```

An archive written to a key has no passphrase. If you are asked for one, it is the ssh key's own:

```sh
rad backup verify --identity ~/.ssh/id_ed25519 <archive>                        # asks
rad backup verify --identity ~/.ssh/id_ed25519 \
    --identity-passphrase-file ~/.secret <archive>                              # for cron
```

In an unattended run, pass only the `--identity` the archive was encrypted to, because the run stops at the first key the passphrase cannot unlock.

Keep the passphrase, or the private half of the key, somewhere that does not die with this disk, because no archive opens without it.

`--plaintext` writes an unencrypted archive, for a store that encrypts it for you (restic, borg, an encrypted disk). `doctor` fails a check while one is the newest archive.

If your key has no passphrase of its own, only the archive's encryption protects it, and anyone who opens a copy can sign as you.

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

A restore refuses (exit `4`) while the node for that home is running, or when the home already holds a Radicle identity or data. `--force` overwrites the config and the databases. It keeps the key when it is the same one, and any repository that has newer work than the archive. The home's `config.json` and policies, and any commits the installed copy lacks, are [kept aside](#commits-kept-aside). When the home has a different key, the restore asks first and then keeps the old one as `radicle.retired`. To get back into a key whose passphrase you forgot, move `keys/radicle` out of the home first, so that the archive's key and passphrase replace it.

When `keys`, `node` or `storage` is a symlink, the restore asks before writing through it, and `--yes` answers yes.

[//]: # (The old headings' anchors. Links already sent out still use them.)
<a id="the-fork-hazard-and-what-this-does-about-it"></a>
<a id="diverged-history-and-what-this-does-about-it"></a>

### Diverged sigrefs, and what this does about it

If you restore a backup taken before your last push and then write on top of it, you sign a second, conflicting version of your sigrefs. Starting the node can be enough. Other nodes cannot merge the two.

So before it writes to your home, `restore` gets each archived repository from the nodes your config names (a private one only from those allowed to have it) and installs the copy that has more. When each copy has work that the other lacks, it installs the network's and keeps the archive's commits [aside](#commits-kept-aside).

Do these two things yourself:

- Name your seeds in `preferredSeeds` in `config.json` before you back up. `restore` asks only the nodes in the archive's config, and `rad` 1.10.3 and later writes none into a new one.
- Stop the node on every other machine that has your key before you restore, because other nodes accept one connection per key.

`restore` exits `3` and names each repository it could not settle, for example because a node gave no answer or there was no node to ask. Do not start the node, write in that repository or announce it until you have checked it.

#### Checking a repository yourself

If `restore` printed a command, run that first. Its `--force` never puts an older copy over a newer one. If that settles nothing, newer work of yours can be in one of these places:

- **A newer archive.** Restore that one with `--force`.
- **Another machine that ran with this key.** Stop its node, run `rad backup` there and restore that archive here with `--force`.
- **Other nodes:** each of your seeds and each node `restore` named, and for a private repository only those allowed to have it. Step 4 of [`RESTORE.md`](./assets/RESTORE.md#4-before-you-start-the-node-or-write-in-a-repository) shows how to check with one, and what to do with each result.

If none of these applies, the archive is the only copy, and this repository is no reason to keep your node stopped.

If a node in your config is gone for good, check with the others instead. After your last restore, take it out of `preferredSeeds` and `connect` in `config.json`, because each restore puts the archive's config back.

#### Commits kept aside

`restore` keeps two things in `~/.radicle/kept-by-restore/` and prints each path: the home's config and policies when the archive's differ, and a git bundle of each copy that has commits the installed one lacks. To get your work out of a bundle, fetch it in a working copy:

```sh
git bundle list-heads ~/.radicle/kept-by-restore/<file>.bundle
git fetch ~/.radicle/kept-by-restore/<file>.bundle \
    refs/namespaces/z6Mk<nid>/refs/heads/main:refs/heads/kept
```

#### Stopping a restore

Run a restore that you stopped again before you start the node, with `--force` if it had already installed the identity.

#### Without a network

`--no-sync` turns the comparison off. When the archive has repositories, the restore then exits `3`, because none of them was checked. Run it again with `--force` and without `--no-sync` when the machine is online, before you start the node or write in a repository.

`--replay-policies` re-applies the seeding and following policies through `rad` instead of copying the policy database, for when the installed Radicle cannot read the archived one.

### Restoring without this tool

You need `tar`, `zstd`, `git`, a POSIX shell and, for an encrypted archive, `age`:

```sh
age -d alice-....tar.zst.age | zstd -dc | tar -x     # or: zstd -dc ... | tar -x, if plaintext
cat RESTORE.md                                       # the whole procedure, in prose
sh restore.sh ~/.radicle                             # or just run it
```

`restore.sh` takes the target home as its argument, falling back to `$RAD_HOME` and then to `$HOME/.radicle`, and refuses a home that already holds a key, repositories, a node database or a config. Install `jq` first if you can, because without it no restored repository gets its `HEAD` set.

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

`?` marks what could not be checked, and `·` what has nothing to check yet.

`doctor` exits `3` when any check fails, or when none passed or warned. `--json` prints the same report as structured data.

## `diff`

Answers "is the newest archive still current?" without a passphrase.

```sh
rad-backup diff || rad-backup      # take a new archive only when something changed
```

It exits `0` when nothing has changed, and `3` when something has or when the last archive is gone, damaged or incomplete. It looks at your repositories, your work in them, and what you seed, follow or block, but not at `config.json` or your key, so take a backup yourself after you change those.

If you move each archive away after the run, `diff` cannot find it and asks for a new one every time. With `--stdout` it cannot tell whether the archive arrived, so put `set -o pipefail` in the script that pipes it, and run `rad-backup verify` on the copy now and then.

## Pruning old archives

```sh
rad backup ls                       # every archive of this identity, newest first
rad backup prune --keep 7           # delete the rest, after showing you what goes
rad backup prune --keep 7 --dry-run # ...or just show it
```

`prune` deletes only archives of your identity in that directory. `rad backup --keep 7` does the same right after each backup.

## Moving to another machine

```sh
rad node stop
rad backup move ~/radicle-move.tar.zst.age
# ...copy the file across...
rad backup restore radicle-move.tar.zst.age      # on the new machine
```

`move` takes a `full` archive, verifies it deeply, and only then retires the key on this machine by renaming it to `keys/radicle.retired`. `--keep-source` skips that. Never run two nodes with the same key, because they make your sigrefs diverge for good.

A move archive also opens in [Grove](https://grove.radicle.tools), even on a phone.

### Moving with a code

```sh
rad backup move --code ~/radicle-move.tar.zst.age
rad backup move-code        # shows the code again, on this machine
```

`--code` encrypts the archive with a random code, so there is no passphrase to make up. Scan its QR code with Grove, or type its letters into `rad backup restore`. The code is kept in `keys/move-code.json`. Together with the archive it gives back the identity, so delete both once the other machine runs your node.

## Paper backups

```sh
rad backup paper --output sheet.html      # then open it in a browser and print it
rad backup paper --words --output sheet.html
```

A one-page sheet with your DID, your key's fingerprint, a QR code, and either the key file itself or, with `--words`, the 24-word recovery phrase that rebuilds it:

```sh
rad backup restore --words
```

Nothing protects a sheet made with `--words`, so anyone who has it can sign as you. Store it the way you store cash. Without `--words` the sheet holds the key file as it is on disk. If your key has a passphrase, a thief cannot use the sheet without it, and neither can you if you forget it. If your key has none, that sheet needs the same care.

## Running it on a schedule

One command sets up a systemd user timer and turns it on:

```sh
rad backup schedule --output /mnt/backups/radicle --keep 14 \
                    --passphrase-file ~/.config/rad-backup/passphrase

# Or to a key, which needs no passphrase file because nothing has to be unlocked to write:
rad backup schedule --output /mnt/backups/radicle --keep 14 \
                    --recipient "$(cat ~/.ssh/id_ed25519.pub)"

# For another time, add any systemd calendar expression, such as --every 'Mon,Thu 04:00'

rad backup schedule --status        # is it on, when does it next run, did the last one fail
rad backup schedule --off           # stop, leaving the unit files in place
```

Without `--recipient` or `--plaintext`, it needs `--passphrase-file` with a file that only you can read, because the timer does not see a passphrase exported in your shell. When `--output` is on a disk of its own, mount it before you run `schedule`, because only then does a run fail while the disk is missing. A laptop that was asleep at the appointed hour takes its backup when it wakes.

The timer runs only while you are logged in. On a server, run `loginctl enable-linger` once, so that it also runs when you are not.

It writes `~/.config/systemd/user/rad-backup.{service,timer}` and the settings they read in `~/.config/rad-backup/env`. To keep your own edit to a unit, delete the two marker lines at the top of it. Each `schedule` rewrites `env`, so pass every option again.

`schedule` does not save `RAD_BACKUP_TEMP_DIR`. To set it for the timer, run `systemctl --user edit rad-backup.service` and add these lines. The folder must exist, outside `/tmp` and `/var/tmp`. Working files are not encrypted, so pick a disk that no sync client uploads and that is not a USB stick.

```ini
[Service]
Environment="RAD_BACKUP_TEMP_DIR=<folder>"
```

On Windows, `schedule` prints a line for you to paste into PowerShell, and exits `4` because it scheduled nothing itself. Once pasted, it has the Task Scheduler take a backup every day at 3:00, or as soon as you are signed in after that. After a run, `Get-ScheduledTaskInfo -TaskName rad-backup` shows a `LastTaskResult` of `0` if all went well.

Or with cron, if you prefer:

```sh
# every day at 03:17, keep the newest fortnight
17 3 * * * RAD=$HOME/.radicle/bin/rad RAD_BACKUP_PASSPHRASE_FILE=$HOME/.config/rad-backup/passphrase RAD_BACKUP_DIR=/mnt/backups/radicle RAD_BACKUP_MOUNT=/mnt/backups rad-backup --keep 14 --yes --quiet
```

`RAD_BACKUP_MOUNT` stops a run while no disk is mounted there. Leave it out when the folder is not on a disk of its own.

Point either at a destination that does not die with this disk: a second disk, another machine, or a folder that a sync client copies off this one. `doctor` cannot recognise such a folder, so it warns when it shares a filesystem with your home.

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

## Configuration

| Variable | Does |
|---|---|
| `RAD_HOME` | The Radicle home to work on. `--home` overrides it. |
| `RAD_BACKUP_DIR` | Where archives go when `--output` is not given. |
| `RAD_BACKUP_PASSPHRASE` | The archive passphrase, so cron is not asked for one. |
| `RAD_BACKUP_PASSPHRASE_FILE` | The same, read from a file, which keeps it out of the process table. |
| `RAD_BACKUP_TIER` | The default tier: `identity`, `state` or `full`. |
| `RAD_BACKUP_KEEP` | Keep this many of this identity's archives in the output directory, deleting older ones. |
| `RAD_BACKUP_IDENTITY_PASSPHRASE_FILE` | The passphrase for the `--identity` key, read from a file. |
| `RAD_BACKUP_IDENTITY_PASSPHRASE` | The same, in the environment, which anything that can see the process can read. |
| `RAD_SOCKET` | The control socket to ask about a running node, instead of the home's own. |
| `RAD_PASSPHRASE` | The *key's* passphrase. `paper --words` reads it to decrypt the key. `restore --words` reads it as the restored key's new passphrase. `restore` and `--stop-node` need it when the key has a passphrase and there is no terminal to ask at. An empty value counts as not set. |
| `RAD` | The `rad` binary to call. |
| `GIT` | The `git` binary to call. |
| `NO_COLOR` | A non-empty value turns off colour, as does `--no-color` and a pipe. |
| `RAD_BACKUP_TEMP_DIR` | Where working files go. Defaults to beside the Radicle home, on a disk that already holds your key. `schedule` does not save it, so [set it for a timer yourself](#running-it-on-a-schedule). |
| `RAD_BACKUP_MOUNT` | The mount point of the backup disk. `schedule` sets it. A run into `RAD_BACKUP_DIR` stops when nothing is mounted there. |
| `XDG_STATE_HOME` | Where this tool remembers what it last wrote. Holds no secrets. |

## What this tool doesn't do

- **It is not a node backup for a public seed.** For thousands of repositories you will be happier with `btrfs send` or ZFS snapshots, and [radicle-seed-prune](https://app.radicle.at/nodes/seed.radicle.at/rad:zxvTkxzouwrYFwycnsctrMT3iM2E).
- **It does not rotate keys.** A compromised key needs a new identity and a delegate change.
- **It does not upload anything or send telemetry.** Where the archive goes is entirely your business.

## As a library

```toml
[dependencies]
radicle-backup = { version = "0.7", default-features = false }
```

Without default features it has no command line, no SQLite and no file system access, so it builds for `wasm32-unknown-unknown`. A wasm build needs two things from you:

- A randomness source for `getrandom` 0.4. In a browser, depend on it with its `wasm_js` feature. Elsewhere, register a custom source.
- A clang that targets wasm32 and an `llvm-ar`, for zstd's C. If the defaults cannot do it, name them in `CC_wasm32_unknown_unknown` and `AR_wasm32_unknown_unknown`.

`ARCHIVE-FORMAT.md` is the specification, and [`tests/fixtures`](tests/fixtures/README.md) holds sample archives to test another implementation against.

## Development

```sh
just check    # cargo fmt --check, the SECURITY.md audit map, the naming, message, shellcheck and cross-file pin checks, clippy, a non-unix build, the library tested and built for wasm without its `cli` feature, then the tests: what CI runs, in that order
```

Contributions are welcome as pull requests or as Radicle patches. `CONTRIBUTING.md` has the details, and `SECURITY.md` says [what to do about a vulnerability](SECURITY.md) and [how to audit this](SECURITY.md#how-to-audit-this).

## Support

If this tool is useful to you:

- 💛 Chip in with a [donation](https://maninak.com/donate).
- 🌱 `rad seed rad:zwuwC3UnuVYy2tvG9dd11QCUbA7J` to keep a copy on the network, and ⭐ star it on [GitHub](https://github.com/maninak/radicle-backup).
- 🗣️ Tell someone who doesn't keep Radicle home backups, or does them manually.

## License

MIT OR Apache-2.0, at your option. Bundle it, fork it, repackage it, vendor it into a distribution.

---

[![A radicle.tools artifact - homegrown apps and tools for Radicle](https://radicle.tools/badge/artifact.svg)](https://radicle.tools)
