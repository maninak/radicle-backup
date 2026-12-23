# Security

## Reporting a vulnerability

Email **security@radicle.tools**, or open a [private security advisory](https://github.com/maninak/radicle-backup/security/advisories/new) on GitHub. Please do not open a public issue for anything that would let someone else read a key.

Expect an acknowledgement within 72 hours and an assessment within a week. If a fix is warranted it ships as a patch release with an advisory naming you, unless you would rather not be named.

## How to audit this

This program holds an ed25519 key that cannot be rotated, revoked or reissued. Every file that decides anything about a secret is in the table. `src/cmd/verify.rs` and `src/cmd/show.rs` only pass an archive passphrase through to `Reader::open`, and `verify --deep` unpacks where `src/cmd/mod.rs` says.

| Read this | To satisfy yourself that |
|---|---|
| `src/key.rs` | The key is parsed, decrypted and re-encrypted in memory only, and every buffer holding seed or passphrase bytes is a `Zeroizing` one. |
| `src/crypt.rs` | Archives are age, each passphrase comes from three places only and knows which of the three secrets it protects, an empty one is refused, and a wrong one is told apart from a damaged file and from a key that stayed locked. `FileKey` (via `unwrap_file_key` and `reader_with_file_key`) holds the key in a heap buffer wiped on drop, so a move copies only a pointer, and opens only an archive whose header MAC it checks. A move code is read with echo on, into a `Zeroizing` buffer. The line buffer std keeps on stdin is not wiped. A passphrase archive's scrypt work factor is age's timed one, capped at 20, and on Linux lowered to fit half the free memory, or half what the tightest cgroup memory limit leaves when that is less, but never below factor 16, 64 MiB, for that reason alone. When age reports a factor outside 10 to 63, it starts from 18, and the CLI says so. |
| `src/cmd/move_code.rs` | Every letter of a code is equally likely, drawn from the OS random source. `keys/move-code.json` is written at `0600` through `Zeroizing` buffers. `move-code` shows nothing while `keys/radicle` holds the identity the move retired, or cannot be read. The `qrcode` crate's buffers and std's stdout buffer keep unwiped copies of the code. |
| `src/move_code.rs` | A code is built and parsed in `Zeroizing` buffers that never regrow. Its `Debug` prints no letter, and a typo is reported by group number only. |
| `src/term.rs` | Text from an archive or a node is printed through `visible`, on one line, with control characters, direction-changing ones and most invisible ones spelled out. A path or name in a printed command is quoted by `shell_word`. |
| `src/perms.rs` | "Owner only" is defined once, applied at creation rather than after it, and admits out loud when a platform cannot promise it. |
| `src/exec.rs` | Nothing is run through a shell but the process that `src/leftover.rs` starts, whose `/bin/sh` line is fixed text and takes the paths as arguments, and no child process inherits a passphrase it has no use for. The list of secrets to scrub is walked through a `match`, so a new one cannot be added without the compiler asking where it goes. |
| `src/container.rs` | An archive from anywhere is hostile input: no absolute paths, no `..`, regular files only, no repository id that would not stay a single directory under `storage/`, and every entry digested against the manifest in both directions. |
| `src/cmd/mod.rs` | Every verb that opens an archive asks for its passphrase through `read_archive_passphrase`, which asks only when the archive header says a passphrase encrypted it, and `Ctx::identities` is the one place the `--identity` key files and whether there is a terminal to prompt on are gathered before `src/crypt.rs` tries them. `beside_the_home` is where `move` and `verify --deep` unpack a key and where a backup bundles repositories: `--temp-dir` when given, else beside the Radicle home, never beside an archive. A link is followed first, and a home that is a mount point is used itself, so the key stays on its disk. A backup that may not write there uses the home itself. `restore` stages there too. |
| `src/cmd/backup/mod.rs` | `ask_encryption` writes a plaintext archive only when `--plaintext` was given, and warns when it does. A passphrase that encrypts a new archive is read for `Sealing`, so it is typed twice. |
| `src/cmd/doctor.rs` | `check_archive_encryption` never prompts: a passphrase archive is judged from its header without being opened, and the `--identity` keys are tried with `is_interactive` forced off, so a key that stays locked is reported as a question the check could not put rather than as a failure or a prompt on a timer. `check_key_protection` reads the key file to say whether it is encrypted and never decrypts it. |
| `src/cmd/paper.rs` | The recovery sheet is the key in the clear: every buffer holding it is `Zeroizing` and sized once, and the one untrusted field (the alias) is HTML-escaped. The exception is inside the `qrcode` crate, which is not reachable from here without `unsafe` or a fork: its module matrix, encoder buffers and renderer string hold copies of the drawing that decode back to the key, and none of them is wiped. |
| `src/cmd/words.rs` | The 24-word recovery phrase typed to rebuild an identity arrives on a `Zeroizing` line and stays in `Zeroizing` buffers through to the key file, written at `0600`. |
| `src/manifest.rs` | `is_identifier`: an identifier taken from an archive is letters and digits and nothing else before it reaches `rad`, so a repository or node id out of a manifest cannot arrive in an argv position reading as a flag. |
| `src/git.rs` | A `HEAD` taken from an archive names a ref before it reaches `git symbolic-ref`, which accepts no `--` and stores what it is handed without checking it, so neither a value read as a flag nor one that climbs out of the repository gets through. `HARMLESS_IN_OLD_HISTORY` lists the faults an archived repository may have and still be restored. Each is a malformed author or date line or a padded file mode, and none is about a path or a submodule. `assets/restore.sh` and `assets/RESTORE.md` have the same list, held equal by `ci/pins.sh`. |
| `src/network.rs` | To compare an archive with the network, a restore copies the private key into a home of its own inside its working files, created at `0700`, and runs a node there. It does so once for each node your config names, one after another, and that node accepts no connection. Each is stopped and its folder deleted before the next one starts. When the key has a passphrase and `RAD_PASSPHRASE` is not set, it is asked for once and handed to `rad` in the environment of each `rad` command that the comparison and the rebuild of the issue and patch lists run. The rebuild gets it only when it opens the key in the home. Each node your config names is asked about the archived public repositories, and about a private one only when the archive lists it as a delegate or on the allow list. `RepoRecord::is_visible_to` decides that, and nobody is asked about a repository whose identity the archive does not have. The node also sends its peers the filter every node sends, which has no ids in it, but lets a peer that already knows an id test for it. The node ids and addresses it hands to `rad` come from the archive, and an entry that does not start with a node id is left out. |
| `src/leftover.rs` | Working files can hold the key or an unencrypted repository. A second process of this program waits for the run to end and, when the run was killed, stops its node and deletes the folder. `clear` stops a node only when the folder has a home for one. A note in the state directory, locked while the run lives, leads the next run to a folder that a power cut left. `sweep` deletes only a folder named `.rad-backup-*` that such a note names and whose lock is free. |
| `src/cmd/restore.rs` | `CONFIG_ALLOWED` is the boundary that stops an archive's repository config making `git` run a command, and `CONFIG_FROM_INIT` beside it is what a restore drops in silence rather than warning about. `assets/restore.sh` enforces the same list, held equal by `ci/pins.sh`. `settle_directories_that_point_elsewhere` decides what a symlink at one of the home's own directories means, and `refuse_a_link_that_appeared_mid_restore` refuses one that was not there when that was settled. `settle_the_key_already_here` reads whose key a home has from the private key file, leaves it in place when it is the archive's identity, and otherwise asks by name first. `retire_the_displaced_key` then renames that key rather than deleting it, leaves a note, and never reuses a name a note already points at. |
| `src/cmd/migrate.rs` | `retire` renames the key of the machine being moved off rather than deleting it, refuses to run while a node is up, and appends to the note beside it rather than overwriting what an earlier move left, and never reuses a name a note already points at. Every retiring move clears an older code of the same identity before the rename and stops if it cannot. With `--code` it saves the new code, replacing any kept code, after the retire is confirmed and before the rename. It deletes the archive of a move it did not complete. Unless `--temp-dir` is given, a move works beside the Radicle home and never beside the archive, because the archive may sit in a synced folder or on a stick. |
| `nix/module.nix` | The NixOS module hands the run the node's private key read-only, through the credential `services.radicle` already gives the node, and reads the archive passphrase as a credential too, so neither ends up in the Nix store, the unit file or the environment, and it refuses a passphrase in `environment`. The run cannot write the node's storage or reach the network, and its working files go to the unit's private `/var/tmp`, so a killed run leaves no unencrypted repository in `directory`, and its copies in `/var/tmp` go when the unit stops. It refuses a `passphraseFile` in the store, and a run with no encryption unless `plaintext` says so. |
| `src/home.rs` | `directories_that_point_elsewhere` answers whether a symlink stands at `keys`, `node` or `storage`, the three directories a restore fills. Everything that writes follows a link at a directory, so a `keys` aimed at a directory somebody else owns is how a private key leaves the home it was restored into. |

Invariants:

1. Anything that could hold key material is **created** at `0600`, and working directories at `0700`, rather than chmodded afterwards: a key that is briefly world-readable has already been read. Windows has no mode bits, and the program says so the first time it writes such a file.
2. A restore never writes through a link at a **directory** without being told to, and never silently. Before the first write, a link at `keys`, `node` or `storage` is named, with the place it leads to, and the run asks. A link that changes after the question was answered is refused, `--yes` included. A symlink at a repository's own name inside `storage` is refused for that repository. At a **file** it writes, the link is replaced and never written through: `write_atomically` unlinks the name and creates it afresh. The `assets/restore.sh` that rides inside every archive refuses every link.
3. A passphrase is never in `argv`, never in a log, and never in a child process's environment. `RAD_PASSPHRASE` reaches `rad` alone, because `rad` is the only thing that signs with the key.
4. The only socket this program opens is the node's control socket. Everything else goes through `rad`, including the node and the fetches a restore runs to compare with the network. No telemetry, no update check, no upload.
5. `unsafe` is forbidden crate-wide, `unwrap` is a denied lint, and CI fails on either.

Two checks to run:

```sh
just repro                              # build the release binary twice, get one (needs cross 0.2.5 and docker)
./packaging/release/verify.sh <dir>     # what you downloaded is what was signed
```

Run the second one from a `rad clone`, not from the copy beside the download: it trusts the `allowed_signers` next to itself.

Then read `ARCHIVE-FORMAT.md` and open an archive with nothing but `age`, `zstd` and `tar`.

## What it does not protect against

- **A machine that is already compromised.** If something can read `~/.radicle/keys/radicle`, it does not need this tool.
- **A passphrase you lose.** No recovery. Print a sheet with `rad backup paper`.
- **`--yes` into a home someone else can write.** It answers the link question yes, so a link planted at `keys` receives the key. Planting one needs write access to the home, which is already enough to read the key.
- **A paper sheet with `--words` on it.** That recovery phrase is the key, in the clear. Anyone holding that sheet is you.
- **Where you put the archive.** An encrypted archive on a hostile server is fine. A `--plaintext` one is not, and `doctor` keeps saying so.

## Supported versions

The newest release. Older ones get fixes only if a report explains why the newest cannot be adopted.
