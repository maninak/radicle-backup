# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [semantic versioning](https://semver.org/spec/v2.0.0.html). The archive format has its own version, tracked in `ARCHIVE-FORMAT.md`.

## [0.7.1] - 2026-12-25

### Changed

- On Windows, `schedule` now prints a PowerShell line that has the Task Scheduler take a backup every day. It used to print a line for cron, which Windows does not have.
- On Windows, `rad-backup` no longer restores to a network share or to a USB stick with FAT or exFAT, or puts its working files there, because other accounts could open your key. To back up a home that is already on one, pass `--temp-dir` with a folder on a local disk.

### Fixed

- On Windows, every command now sees whether your node is running, as on Linux. It used to take every node for stopped, so a restore could write into a home that a running node was writing into too.
- On Windows, `restore` no longer hangs while it compares your repositories with the network.
- On Windows, `rad-backup` now finds your Radicle home in your user folder, as `rad` does. It used to stop and ask for `RAD_HOME` or `--home` when `HOME` was not set.
- On Windows, the commands it prints for a home you chose now work in PowerShell.
- Two backups that write to the same file at the same time no longer mix. The one that finished first could leave the other's unfinished archive there.
- `backup` to a folder now deletes the unfinished archives that killed backups of the same identity left there more than 12 hours earlier. It leaves those of version 0.7.0 and older, which end in `.tar.partial` or `.tar.zst.partial`. Delete them yourself when no backup is running.
- Two runs that write the same file in your home at the same time, such as the key or `config.json`, no longer leave it cut short. `rad-backup` also deletes what a killed run left of such a file, and warns about one that version 0.7.0 or older left, because it may hold your key.
- `restore` also checks the version of `radicle-node`. With one older than 1.8.0 it does not compare your repositories with the network, and exits `3`. It now says what to do when `rad` or `radicle-node` was built without a version number.

### Security

- On Windows, only your account and administrators can now open the keys, archives and working files it writes, except an archive on a network share or on a USB stick with FAT or exFAT. They used to get the rights of the folder they were in. Files an older version wrote keep the rights they have.

## [0.7.0] - 2026-12-23

### Upgrading

- If your scheduled backups go to a separate disk, mount it and run `rad backup schedule` again with the same options. Until you do, a run without that disk still writes into a plain folder on your main disk and passes for a backup.
- If a cron job or your own timer runs `backup --stop-node` and your key has a passphrase, set `RAD_PASSPHRASE` for it. Without it, the job now stops before it takes a backup.

### Added

- `-v` also prints what `rad` and `systemctl` say while `backup`, `restore` and `schedule` run.

### Changed

- `restore` now gets your work from the network before it writes to your home, and installs the network's copy of a repository when that one is newer ([details](./README.md#diverged-history-and-what-this-does-about-it)). It used to install the archive's copy and warn afterwards, and starting the node on that copy could split your history for good.
- `restore` now exits `0` only when every node it had to ask gave an answer about every repository. Otherwise it exits `3`, names the repository and any node that gave no answer about it when others did, and does not tell you to start the node. It used to say that no other node reported work missing from the archive, even with no node reachable.
- `restore` asks only the nodes your config names, and about a private repository only those the archive says may have it, so a newer copy on any other node goes unseen. It lists the other nodes that announce your repositories. It exits `3` when your config names no node it may ask about a repository, or when your nodes handed over only older copies, or none while another node announces the repository.
- `restore` and `backup` now open their closing report with `!` or `✗` when they exit `3`. They used to open with `✓`.
- `restore` now prints one line per repository with what the network answered, then groups them by what you have to do. For those left unchecked it says not to start the node yet, quotes what `rad` said and prints the command that checks them ([details](./README.md#checking-a-repository-yourself)). It used to end by telling you to start the node.
- `restore --no-sync` now exits `3` when the archive has repositories, because it checks none of them. It used to exit `0`.
- `restore --force` now keeps a repository in the home that has newer work than the archive, yours or a peer's, and saves what the installed copy lacks in the home's `kept-by-restore` folder. It used to overwrite the newer work.
- `restore --force` now keeps the home's `config.json` and policies in `kept-by-restore` when the archive's differ. It used to overwrite them.
- `restore --force` now leaves the key in the home as it is, with its passphrase, when the archive has the same key. It used to replace it with the archive's.
- `restore` now refuses, with exit code `4`, when `keys/radicle` is a link to a file that is not there, such as one on a detached disk. It used to replace the link with the archive's key.
- `restore` now lists the repositories you seed that are not in the restored home, and says how to get your own work back in them.
- `restore` now asks for the passphrase of the Radicle key in the archive, because the comparison needs the key. After three wrong tries it stops before it installs anything. It also stops, with exit code `4`, when `RAD_PASSPHRASE` is wrong, or is not set and there is no terminal to ask at, such as under cron.
- `restore` compares with the network only with `rad` 1.8.0 or newer. With an older one it installs the archive's copies, lists every repository for you to check and exits `3`.
- `restore` can now wait up to two minutes for a node that still counts your last connection.
- `restore --json` now has `newerCopyRestored`, `signedOnNodeStart`, `downloadsWithoutOwnWork`, `kept`, `settingsKept`, `policiesNotRestored` and, for each repository, `noAnswerFrom` and `notAsked`. `newer-copy-restored` is a new `standingId`.
- `verify --deep` now restores every archived repository into a temporary folder. It used to pass an archive with a repository that git refuses to restore.
- `restore.sh` and the steps in `RESTORE.md` now refuse a home that has repositories, a node database or a config. They used to look only for a key, and took newer work back to the day of the archive.
- `diff` now also exits `3` when the last archive is gone, has another size than when it was written, or lacks a repository it should have or a private one. It used to exit `0`, so `rad-backup diff || rad-backup` took no new backup. `diff --json` names the private ones in `privateRepositoriesNotArchived`.
- `schedule` now refuses a file name for `--output`, a passphrase file it cannot read and a recipient that is not a valid key, and it creates a missing folder. It used to install a timer whose every run failed, or replaced the archive before it.
- `schedule` now asks before it switches the timer to another home.
- `backup --stop-node` now exits `3` when the node did not start again, and prints the command that starts it. It used to exit `0`.
- `backup --stop-node` now refuses, with exit code `4`, when your key has a passphrase and `RAD_PASSPHRASE` is wrong, or is not set and there is no terminal to ask at. It used to stop the node, which then stayed down unless a service started it.
- `backup` now names the repositories it could not save and quotes the reason, below the path of the archive. It used to print them between its other messages.
- `backup`, `restore` and `schedule` no longer print the messages of `rad` and `systemctl` between their own. A failure still quotes the reason, and `-v` prints every message.
- `restore` now lists each policy it could not restore as the command that restores it.
- `doctor` now says to do any check your last restore asked for before you start the node, announce a repository or add a delegate.
- Every printed `rad` command that acts on a home now names it when you chose one with `--home` or `RAD_HOME`. Some acted on the default home.
- `doctor` now opens its summary with the mark of the worst result. The summary used to have no mark.
- `verify` now says that an archive is intact, and names the repositories that are missing from it, in `repositoriesMissing` with `--json`. It used to say that such an archive is complete.

### Removed

- `restore --json` no longer has `aheadOfAStaleRecord` or the `standingId` `ahead-of-a-stale-record`. Such a repository is now in `ahead`, with the `standingId` `ahead`.

### Fixed

- `restore` no longer leaves out a repository over a malformed date, author line or file mode in old history. Git 2.46 and 2.47 still refuse one.
- `restore.sh` now restores the other repositories when git refuses one, names that one and exits `3`. It used to stop there.
- `RESTORE.md` and `restore.sh` now show how to check for newer work with a clone. They used to give a `rad sync` command that never fetches your own work.
- A command that is killed now deletes its working folder, and a killed `restore` stops the node it started. They used to leave a copy of your key or of private repositories on disk.
- A backup now skips a folder in `storage` that is not a repository, such as `z<rid>-old`, and names it. It used to stop.
- The working files of `restore`, `move` and `verify --deep` now stay on the disk that holds your key when `~/.radicle` is a link or a mount point. They could be written to another disk.
- A killed `backup` no longer leaves unencrypted private repositories in the folder of its archives, where a sync tool could upload them. Working files are now beside the Radicle home.
- A scheduled run now fails when the backup disk is not mounted. It used to write into a plain folder on this disk.
- An incomplete backup to a fixed file name no longer replaces the archive there. It is written beside it as `incomplete-<name>`, which the next incomplete one replaces.
- `prune` and `--keep` now keep an archive dated in the future and do not count it. They used to count it as the newest and could delete the archive just taken.
- `doctor` now fails when the newest archive has another size than when it was written, and warns when the last scheduled run failed or a private repository has work that is in no archive. It used to pass all three.
- `backup` and `doctor` now count a private repository as held elsewhere only when another node was seen holding it. They used to count a peer you allowed that never fetched it.
- `restore` no longer warns that another node has work missing from your copy when that node only has what the restore itself just signed.
- `restore` now rebuilds the lists of issues and patches with the passphrase you typed, and says to run `rad auth` when it has none. It used to print a retry command that failed the same way.
- `restore` now stops when something else wrote to the home while it ran, for example a second restore. It used to write over it.
- `restore` now compares with the network when your key has no passphrase and `RAD_PASSPHRASE` is set. The node it starts for that used to die, so nothing was compared.
- `backup --stop-node` now starts the node again when your key has no passphrase and `RAD_PASSPHRASE` is set. The node used to stay down unless a service started it.
- `restore` without git now says to run it again with `--force`. The command it used to give was refused.
- An empty `RAD_PASSPHRASE` now counts as not set, as it does for `rad`. `paper --words` and `restore --words` used to refuse it.
- `backup` no longer tells you to pass `--repos private` for a repository that it tried to save and could not.
- `restore` now exits `3` when the policies in the restored home cannot be read. It used to print a warning and exit `0`.
- `--quiet` now keeps the names under a warning of `diff`, and the line that says what to do under one of `backup` or `schedule`.
- Control characters in a name or an error from an archive or another node are now printed as text such as `\u{1b}`, and so are most invisible ones and those that turn the direction of text. They used to reach the terminal, which obeys them. A name is always on one line.
- On Windows, a path in a printed `rad backup` command is now in double quotes, which cmd.exe and PowerShell both read.
- `restore` now brings back policies from an archive that has them only in `policies.json`, such as one from Grove. It used to leave them out without a word.
- `restore --replay-policies` into a new home no longer reports policies as refused when they were restored.
- `restore --force --replay-policies` no longer deletes the policies a home already has when the archive has none to replay.

## [0.6.1] - 2026-12-16

### Changed

- Passphrase archives now need at most 1 GiB of memory to open, so Grove can open them in a browser. That makes the passphrase somewhat easier to guess on a fast machine, so choose a long one. Take a new backup to open an older archive in a browser.
- `doctor` shows how much memory the newest passphrase archive needs to open, and warns when that is unusually low.

### Fixed

- On Linux, `rad backup` no longer runs out of memory when little is free. It uses at most half the free memory, within any container or systemd limit, and says when that weakens the archive.
- On Linux, `restore`, `verify` and `show` now warn when an archive needs more memory than is free. They used to crash with no message.

## [0.6.0] - 2026-12-15

### Added

- `rad backup move --code` encrypts the move archive with a random code, so there is no passphrase to make up ([details](./README.md#moving-with-a-code)). When the move finishes, it shows the code as a QR code for [Grove](https://grove.radicle.tools), the Radicle client that runs in a browser, to scan, and as 35 letters in groups of five to type. `restore`, `verify` and `show` ask for the code and name the group a typo is in. `rad backup move-code` shows the code again on this machine.
- A NixOS module backs up the node that nixpkgs' `services.radicle` runs, once a day ([details](./README.md#on-nixos)). It reads the node's key from the systemd credential the node already uses. It needs nixpkgs 26.05 or later, and one of `recipients`, `passphraseFile` or `plaintext`. Its options are under `services.radicle.backup`.
- For library users, `radicle_backup::move_code` reads and makes move codes, also with `default-features = false`. `ARCHIVE-FORMAT.md` specifies them for other implementations.

### Changed

- `move` now refuses an archive path where a file already exists. It used to replace that file.
- A `move` that stops before it retires the key, such as when you decline or the archive fails its check, now deletes the archive it wrote. It used to leave it on disk.
- Without `--code`, `move` now protects its passphrase the same way on every machine, so the archive opens in Grove even on a phone. It used to scale that protection to the machine's speed, so an archive from a fast machine could be too heavy for a phone to open.
- `restore --no-reconcile` is now `restore --no-sync`, `--scratch-dir` is now `--temp-dir`, and `RAD_BACKUP_SCRATCH_DIR` is now `RAD_BACKUP_TEMP_DIR`. The old names still work.
- Messages across commands use plainer words, such as `diverge` where they said `fork` and `encrypted` where they said `sealed`. `doctor`'s summary now reads like `5 passed, 1 warning, 1 failed`.
- `doctor`'s `unshared work` check is now called `sync status`, also in the `topic` field of `--json`. Its `checkId` stays `unshared-work`.
- For library users, a build for `wasm32-unknown-unknown` now needs `getrandom` 0.4 with its `wasm_js` feature, instead of 0.2 with `js`. `Error` now wraps `ssh-key` 0.7 errors and converts from `age` 0.13 errors, and `archives::file_stamp` takes a `jiff` 1 `Timestamp`.

### Fixed

- `move` on a machine whose key an earlier move retired now says that a move retired the key, and how to get the code or the key back, and exits `4`. It used to say there was no identity, and exit `1`.
- Bash completion now offers each command's options and their values, such as `rad-backup restore --<Tab>`. It used to offer only file names after a command.
- An age key file given to `--identity` that does not parse now gets age's own reason, such as which line is wrong. It used to be called an invalid SSH identity.
- An age plugin key, such as one from `age-plugin-yubikey`, is now named as a key `rad-backup` cannot use, and the other `--identity` keys are still tried. When it is the only key, `rad-backup` exits `4`.
- A backup or `move` to a bare file name, such as `node.tar.zst.age`, is now on disk before the command finishes, as with any other path. It used to warn that a crash right after could lose the archive.

### Security

- `move` and `verify --deep` now unpack and check an archive beside the Radicle home, unless `--temp-dir` is given. They used to do it beside the archive, so the unencrypted private key sat in the archive's folder while the check ran, and stayed there if the check was interrupted. If that folder is synced, its client could upload the key. If an earlier `move` or `verify --deep` was interrupted, look in the archive's folder for a `.rad-backup-<number>` folder and delete it.
- `age` and `ssh-key` are updated to fix RUSTSEC-2023-0071, an RSA timing leak in the code that opens an archive with an ssh-rsa `--identity`.
- The same updates and a `serde_json` update clear five advisories in code a release build of `rad backup` never runs: RUSTSEC-2026-0387, RUSTSEC-2026-0620, RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659.

## [0.5.0] - 2026-11-19

### Added

- `radicle-backup` is now also a Rust library, so other programs can read and write `rad backup` archives. With `default-features = false` it has no command line, no SQLite and no file system access, and it builds for WebAssembly. `tests/fixtures` holds sample archives that another implementation can test against.

### Fixed

- `restore` now waits up to a minute for each node it asks when it compares your repositories with the network. It used to give up after 9 seconds, so a large repository could show as "could not be compared".
- `restore --force` over a node that crashed or was killed could restore damaged databases, because of files the crashed node left behind. It now restores them exactly as archived.
- `--identity` now takes an age key file as `age-keygen` writes it, with its `#` comment lines.
- `doctor` now fails a passphrase archive whose encryption header cannot be read. It used to call it fine.

### Security

- `verify` and `restore` now refuse an archive with clashing or oddly spelled file names, such as `./a/b` beside `a/b`, names that differ only in case, or `NUL`. Such an archive could pass `verify --deep` and then restore different files from the ones it checked.
- `verify` and `restore` now refuse an archive that holds anything but plain files. A crafted tar header of a few kilobytes could make them use hundreds of megabytes of memory.

## [0.4.2] - 2026-11-06

### Fixed

- `restore --words` now also sets your node's alias, so `rad node start` works right after it. It asks for the alias printed on your recovery sheet. It used to restore only the key, and `rad` could not start a node from that home.
- A passphrase-protected archive written on a much faster machine now opens on a slow one. `age` makes a passphrase cost about a second to check on the machine that wrote the archive, so a slower machine takes longer. `rad backup` first says how long the check will take and how much memory it needs. It used to refuse, and said the right passphrase was wrong.
- `move` now reminds you to set up timed backups again on the other machine, and to turn off the timer on this one. The archive does not carry the timer, so the other machine took no backups and nothing said so. `schedule --off` now also works after `move` retired the key on this machine.
- Several small `restore` fixes:
  - When rebuilding a repository's issue or patch list fails, `restore` now prints the exact command to retry it.
  - The commands `restore` and `restore.sh` print to run by hand now work when the Radicle home's path holds a `'`.
  - A restore stopped while it rebuilds the issue and patch lists still records which archive it came from, so `doctor` and `diff` know.
  - The messages `restore.sh` prints no longer garble a path that holds a backslash.
  - `restore --replay-policies` now works when your Radicle cannot read the archived policy database, which is what the flag is for. It used to copy that database in anyway, which could break the replay.
- A damaged archive is now named in the error that reports the damage. `verify` and `restore` used to print only a bare message such as "Data corruption detected".

### Security

- The zstd library that compresses and reads archives is updated to a release that fixes several memory-safety advisories. As far as the advisories describe them, none reach the way `rad backup` uses zstd.

## [0.4.1] - 2026-10-16

### Fixed

- A restored home now automatically lists its issues and patches. `rad issue list` and `rad patch list` used to show nothing after a restore, until their cache was rebuilt by manually running `rad cob migrate`, then `rad issue cache --repo <rid>` and `rad patch cache --repo <rid>` for each repository.
- `ls`, `show`, `verify` and `prune` now say when the directory they look in for archives does not exist, such as one your last archive went to that has since been moved. They used to say it held no archive. `prune` now exits `4` there. It used to exit `0`.

## [0.4.0] - 2026-09-14

### Upgrading

- If you already used `rad backup schedule`, run it again with the same flags, then take a backup. The timer it set up may not have found `rad`. Its backups then left out your private repositories, and with `--keep` they may have deleted the older archives that still had them.
- If a script matches text in `doctor`, `verify` or `restore` `--json` output, change it. For `doctor` and `verify`, match each check on its new `checkId` instead. The `doctor` checks once called `delegate quorum`, `other seeds` and `signed refs propagation` have the ids `sole-delegate`, `public-repositories` and `unshared-work`. For `restore`, read the `atRisk`, `ahead` and `notChecked` lists.

### Added

- `doctor --json` and `verify --json` now give each check an id that stays the same when the wording changes. It is called `checkId`. `restore --json` gives each repository one too, called `standingId`.

### Changed

- Output across commands is reworded into plainer, more immediately understandable sentences. The summary after a backup labels each line.
- `doctor` shows a check as skipped when there is nothing to check yet, such as before your first backup. It used to count those as "could not be checked". `--json` has a new `skipped` verdict and count.
- `doctor` warns that you are the only delegate of a repository only when rad-backup knows of no backup of your key.
- A backup with the node running no longer shows a warning. It notes that a repository syncing during the backup may be saved slightly behind.

### Fixed

- A backup of private repositories that cannot find `rad` now exits `3`. Without `rad` it cannot tell which repositories are private, so it saves none of them. It used to exit `0`, so a scheduled run looked successful.
- `--keep` and `prune` no longer delete your last complete archive when the newer ones are missing repositories.
- Commands that look for your archives now skip a file that is only named like one, such as a renamed copy. `prune` and `--keep` used to delete such a file first.
- A timer set up by `rad backup schedule` now finds `rad`, even in `~/.radicle/bin`. A timer does not see your shell's PATH, so `schedule` now saves where `rad` is. When `schedule` cannot find `rad`, it sets up no timer.
- `schedule` now refuses a path that systemd would misread, such as one with a backslash or a line break. The crontab line it prints for a machine without systemd now works when a path contains `%`.
- When `restore` could not compare a repository, it now tells you to clone it into a new, empty `RAD_HOME` before you write. It used to suggest `rad sync --fetch`, which cannot show that another node has newer work of yours.
- `restore` now says to stop the old machine's node, if it still runs, before you start the node on the new machine. It used to talk about "the other" node as if one were running.
- `restore --no-reconcile` no longer warns that repositories could not be compared. You turned the comparison off, so there is nothing to warn about.
- `diff` now compares which repositories you seed and block, and which peers you follow and block. It used to compare only how many, so swapping one for another showed no change. This starts after your next backup or restore. `diff --json` lists the changes in a new `policies` field, which is `null` until then.
- `diff` no longer lists a new repository twice.
- `verify --deep` now shows a failed line for the archived repositories when any of them could not be opened or was empty. It used to show a passed line beside those problems, or no line at all.
- `doctor` and other commands no longer warn about a helper file next to the node's database. SQLite creates that file, and it is harmless.
- Several `doctor` findings are corrected. It no longer warns about a recent backup sent to standard output, or claims a machine was never restored. It now says when your node holds no public repositories. When your private repositories are in a different archive from the one it found, it names that archive. On a first run it suggests a full path for `--output`.
- A backup no longer prints the same warning twice, or says the node is running when it could not tell.
- `show` now lists an archive's old warnings under "noted when this archive was taken". They used to look like current warnings.
- In a script, `prune`, `rad backup move` and `restore --words` now tell you which flag to add when they cannot ask you. They used to give advice that did not fit, such as dropping a `--dry-run` you had not passed.
- An empty passphrase no longer suggests `--plaintext`. That flag only matters when you create an archive.
- When `RAD` is set to a program that cannot be run, commands now say so. They used to say `rad` was not on PATH.

## [0.3.0] - 2026-09-11

### Added

- `doctor` now opens the newest archive with the `--identity` key on hand and says whether it still opens. An archive encrypted to a key nobody has any more was reported as a working backup. One sealed with a passphrase is judged from its header and never opened, because a health check that prompts is one people stop running.
- `--identity-passphrase-file`, `RAD_BACKUP_IDENTITY_PASSPHRASE_FILE` and `RAD_BACKUP_IDENTITY_PASSPHRASE`, so an unattended run can open an archive encrypted to an ssh key that has a passphrase on it. It is a different secret from the archive's own passphrase, and `--help` says which is which.
- A `--recipient` run now names the key the archive will need to be opened. Until now only the note beside the archive said so, and that note is read in the middle of a recovery.

### Changed

- `restore` now asks other nodes what they hold of your signed refs, instead of reading back the refs it had just written. Every restore used to report every repository "in step with the network", which is the one answer that means safe to write, because a fetch over a repository already in storage ignores your own key: the archive was being compared with itself. It now fetches, waits twenty seconds for other nodes to answer, and reports `another node holds signed refs this copy does not have` at exit `3`.
- A restore that meant to compare and could not, now exits `3` instead of `0`. No `rad` on `PATH`, a node that would not start and a fetch that did not work all leave the fork hazard unexamined, and a scheduled restore reporting success over that was the last anyone heard of it. The home is fully restored either way: `3` says the fork check did not run, not that anything is missing. `--no-reconcile` still exits `0`, because a check you declined is not a check that failed.
- `restore`'s verdicts and `--json` fields changed with that comparison, so anything matching on them needs updating:

  | Was | Is now |
  |---|---|
  | `in step with the network` | `no other node has reported holding anything else` |
  | `diverged from the network` | `another node holds signed refs this copy does not have` |
  | `holds work the network has not seen` | `holds work no node that answered has`, or `holds work no node had when the archive was taken` |
  | `the network was ahead, and has been taken` | gone: a pull cannot establish it |
  | `not checked` | `could not be compared`, or `nothing to compare it with` |
  | `"diverged"`, the list | `"atRisk"` |
  | `"notChecked"`, a count | `"notChecked"`, the list of repositories it used to count |
  | | new: `"ahead"`, `"aheadOfAStaleRecord"`, `"nothingToCompare"` |

- `restore` now compares repositories it used to skip: any repository you first wrote in after the backup was taken, and a private one another delegate or an allowed peer can hold. Only a repository announced to nobody, delegated to you alone and allowed to nobody is left uncompared. The report names up to five of those and `--json` carries them all.
- `doctor` exits `3` when every check came back "could not be checked", instead of `0`. A run with no `rad`, no readable node database and no archive to open established nothing, and the exit code a monitoring probe reads called that clean. A report mixing "could not be checked" with real answers still exits `0`.
- `doctor --backup-dir` is now `doctor --dir`, matching `ls` and `prune`, and the checks look in it rather than only naming it in a remedy. `--backup-dir` keeps working and is not going away.
- `rad backup man` at a terminal now exits `1` with the ways to read the manual, instead of printing the man page file's markup, which is unreadable there. Redirected to a file or a pipe, it still prints the page.
- `--help` now puts the options that work with every command, such as `--home` and `--json`, under a heading of their own, `Global options`.

### Fixed

- A restore into a home that holds repositories but no key now refuses (exit `4`) instead of going ahead. A home counted as empty when its key had been retired by an earlier `move`, deleted, or merely could not be read, and the restore then rewound every repository's refs, other peers' namespaces included. `--force` still overwrites, and names what it is about to write over.
- A home whose `keys` directory could not be listed all the way through is no longer read as one holding no key an earlier `move` retired, which is the answer that let a restore go ahead over somebody's displaced key.
- `restore` no longer says your peer history has forked because `git` could not answer. An object git cannot read produced the same verdict as a real divergence, which is the most alarming thing this tool says. Such a repository is reported as uncompared now, and a comparison that fails no longer costs the list of which repositories did not come back at all.
- A passphrase-protected ssh key now opens an archive encrypted to it. No prompt appeared and the run said the key did not open the archive, which is false and is the worst thing to tell somebody mid-recovery. A key of a type `age` does not support, such as an ecdsa key sitting next to the right ed25519 one, is now named and skipped rather than ending the run.
- Whether a node is running is answered from the socket `rad` itself would use, and a socket that could not be asked is no longer read as a stopped node. `RAD_SOCKET` was ignored, so a node started under it was invisible, and a permission error answered "stopped" about a node that was up. `restore` and `move` refuse rather than guess, and a backup that cannot tell says so in the archive.
- A relative `--output` is recorded as the path it resolves to, not as it was typed. `rad backup --output backups/nightly.tar.zst` left `doctor`, `ls` and `diff` looking for it under whatever directory they were run from, and reporting the archive missing.
- `doctor` judges the newest archive by looking at it, rather than by its own record of the last run. Machines with working nightly backups were told "no archive has ever been taken for this identity", because the timer runs as another user or the home came back through `restore.sh`, and an archive written with `--plaintext` was called encrypted.
- `schedule --status` recognises a timer that systemd reports as `enabled-runtime`. It was compared against the exact word `enabled`, so the owner of a live timer was told no backup was scheduled on the machine.
- `ls` reads whether an archive is encrypted from the file rather than from its name. `rad backup --stdout > name.tar.zst` writes an encrypted archive under a name that says otherwise, and the listing told its owner it could be read by anyone. An archive whose first bytes could not be read says so, and `ls --json` can report `"encrypted": null`.
- `rad backup` no longer fails outright when heartwood renames a table in the node database. Two of its three readers aborted the run with an sqlite error; every reader answers "not known" now and names the table that has moved on, in the run's output and in the archive's warnings.
- A node database that will not open no longer ends the whole `doctor` report before a single check has printed. The three checks that read it say so and name the error, and none of them turns a file it could not open into a finding: `private repositories` used to be the one that could, calling a repository "on no other node" off a routing table nobody had read.
- `doctor` no longer sends you to start a node that is already running when the node database is there and will not open, or holds a table this build cannot read. Both arrived at the check as the same empty answer as a node that has never run.
- `doctor`'s `key copies` check no longer passes a home it knows nothing about. `sudo rad-backup restore` writes its record into root's state directory and `restore.sh` writes none at all, so the two people most likely to be holding a second copy of their key were the ones told they were not.
- `doctor` no longer tells you to `rad sync --announce` repositories that may be private. With no `rad` on `PATH` nothing looks private, and two checks counted every undescribed repository as public; both say when they could not describe them all now.
- `doctor` no longer reports a private repository somebody else delegates as being in no archive and on no other node. A second delegate holds it by definition.
- `doctor`'s `private repositories` check says that it is going by this tool's own record of the last run. It printed "all N of them are in the newest archive" as a pass in the same report whose freshness line said that archive was missing.
- `doctor` no longer reports work as stranded on this disk because the node's own record spells a commit id in uppercase.
- A state file that is there and cannot be read is no longer reported as one that was never written, and a permission error on it no longer ends the whole `doctor` report.
- A restore no longer reports seeding and following policies an identity-tier archive never carried. The numbers came from the manifest rather than from the database that was installed, and the next `diff` blamed the difference as drift.
- `restore --replay-policies` on a machine without `rad` now refuses before anything is written. It used to exit `4`, the code that means nothing was written, over a home it had already rewritten, and skip the record of where the home came from on the way out.
- A restore that cannot tell whether a node is running because the home's path is too long now says which path it is, how long a control socket may be, and what to do about it. It printed `path must be shorter than SUN_LEN` and stopped, naming none of the three. On macOS the system temp directory alone spends half the budget, so a home a couple of directories deeper than usual runs out of it.
- A repository whose `packed-refs` cannot be read is named in the run's output rather than passed over as somebody else's. With `rad` also unavailable, `--repos mine` wrote an archive missing it and said nothing.
- A dry run says when part of storage could not be measured. The estimate is meant to run high, and an unreadable directory silently counted as zero was the one thing making it run low. `--json` says so too.
- A home displaced twice keeps both notes about it. `DISPLACED.txt` was overwritten, so a second `restore --force` over another identity left two retired keys and one paragraph naming only the newer, and the older key was the one nobody could place. The note is also written at `0644`, like a home's other documents, rather than at whatever the umask gave.
- The note a `move` leaves behind names the key that move actually retired, and no longer destroys the note the move before it left. A second move puts its key at `radicle.retired.2` while the note still said `radicle.retired`, sending the one person who reads that file to the wrong key.
- A `move` no longer fails over that note. The key is renamed first, so a note that could not be read or written ended the run saying the move had failed, over a machine whose key was already retired, and withheld the line naming where the key went. Both failures are said out loud now and the move finishes; a note that is there and unreadable is left exactly as it is.
- `rad backup move --keep-source` no longer writes an archive claiming the source machine retires its key. A home restored from it was told the machine it came from was safe.
- The `RESTORE.md` inside every archive said `rad-backup restore` "refuses to continue" when the histories have diverged. It does not: it compares after restoring, names those repositories and exits `3`, which is what it says now.
- The note written beside a recipient-encrypted archive gave a command that cannot open it: `age -d <file>` asks for a passphrase such an archive does not have, and the `rad-backup` lines beside it left out `--identity`. It names the keys the archive was encrypted to now, and how to give one.
- `schedule` no longer overwrites a unit file it cannot read. A hand-written unit saved unreadable, or holding bytes that are not UTF-8, was the one file the "not written by this tool" check could not see.
- `prune` and `rad backup --keep` say when the note beside an archive they deleted would not go. The archive went, the note describing it stayed, and the error saying why was dropped.
- `ls`, `prune`, `--keep` and the default archive see an archive that is a symlink, and refuse to act on a directory holding an archive of this identity they could not examine, instead of listing it as 0 B or leaving it out.
- `prune --dir` and `doctor --dir` say in `--help` that they read `RAD_BACKUP_DIR`. They always did, but only `ls --dir` said so.
- The man page now documents every command and its options, such as `restore --force` and `restore --no-reconcile`, which were in `--help` only. It sent readers to a `rad-backup-<command>(1)` page per command that no package installs.
- `verify` says "2 problems" rather than "2 problem(s)".

### Security

- A repository config out of an archive can no longer make `git` run a command. It was copied into `storage/<rid>/config` verbatim, where `core.pager`, `core.fsmonitor` and `remote.<name>.url = ext::sh -c ...` are each run on an ordinary operation in that repository. A restore now carries over the node's name and DID and nothing else, because everything else in that file is what `git` works out about the disk it is running on, and it names what it left behind. A config git cannot parse costs those two settings, not the repository. The shipped `restore.sh` and the commands in `RESTORE.md` do the same.
- The signed-ref oids in a manifest are checked before they reach `git`, and a manifest whose node id is not the key it carries is refused. A value out of an archive nobody vouched for could be read by `git` as one of its own flags, and a node id that disagreed with the key made every repository come back with nothing to compare, so a restore exited `0` having compared nothing.
- A restore now says where `keys`, `node` or `storage` leads when one of them is a symlink, and asks before writing anything. Everything that writes walks through a link standing at a directory, so a `keys` aimed at a directory somebody else owns took the private key out of the home and left it there, and a `storage` aimed at one took every repository, private ones included. A run with nobody to ask refuses; `--yes` answers yes, because an unattended restore into a deliberately relocated `storage` has to be possible, so `--yes` is now also the flag that says "write through my home's links". `--force` is not: it is permission to overwrite what is in the home, never to write outside it. The same three are read again after the archive is unpacked and before the repositories go in, and a link that has changed since the question was answered is refused whatever the flags say. A symlink at a single repository's own name skips that repository and finishes the rest.
- The `restore.sh` inside every archive refuses such a home outright, and refuses a symlink at the identity, its public key, `config.json` or a node database as well: it copies with `cp`, which writes straight through one, where `restore` replaces the link instead. A dangling link at the key's own name is not a file, so the guard that refuses an occupied home used to walk straight past it. The blocks `RESTORE.md` gives somebody to paste refuse such a home too, both the one that puts the identity back and the one that puts the repositories back.
- `restore --words` writes the public key the way it writes the key beside it, so a symlink standing at `keys/radicle.pub` is replaced rather than followed and truncated, and the file lands at `0644` rather than at whatever the umask allowed.
- The `rad seed`, `rad block` and `rad follow` lines that `RESTORE.md` builds out of `policies.json` are quoted. They are printed for somebody to read and then run, and the repository ids, peer ids and scopes in them come out of the archive, so one carrying `; curl ... | sh` was a second command on a line that otherwise looked ordinary. Quoted, the worst an archive can do there is hand `rad` a name it rejects.
- A restore says when the git it is using checks nothing inside a bundle. It passes `fetch.fsckObjects`, which is the whole of what stops a bundle writing a tree entry named `.git` into storage, and git consults it on a bundle only from 2.46: every older git accepted the setting and ignored it. `restore` and the shipped `restore.sh` both say so now, and name the git that runs the check. Both also read a release-candidate version such as `2.45-rc1` as one they cannot tell about, which in the script meant printing a shell error at somebody mid-recovery.
- `schedule` refuses a home, output path or `--passphrase-file` with a line break in it, instead of writing it into the file systemd reads a setting at a time. A directory whose name carries a newline is legal, and everything after it became a second setting in a file an unattended timer reads.
- The `keys/` directory a recovery sheet rebuilds, the home it rebuilds it in, and the state directory every run keeps its record in, are owner-only rather than whatever the umask gave. The files inside were already owner-only; the names were the leak, one per DID this machine holds a record for.
- Setting up a timer no longer leaves a copy of the archive passphrase in freed memory. It asks systemd for its whole environment to find out whether the passphrase is already kept there, and that answer was read into an ordinary buffer.
- `restore --words` no longer leaves partial copies of the 24 words in freed memory. The line they are typed into started empty and grew as it was read, and every growth left what had been read so far behind, where the wiping around the finished buffer never reaches.
- `paper` no longer leaves plaintext copies of the key in freed memory while escaping it, rendering its QR code, or filling the sheet. The buffer was sized counting each value once, and the sheet names the alias twice, so a long enough alias grew it halfway through and left a copy of the key behind. The sheet it prints is byte for byte the same.

## [0.2.1] - 2026-08-22

### Fixed

- `nix build` works again. The flake runs the test suite as part of the build, and one test needs `jq` to read a manifest the way the shipped script does, which the build environment did not have, so v0.2.0 would not build from the flake at all.
- The `restore.sh` inside an archive refuses the same `HEAD` values `rad backup` refuses. It used to let through a few that git itself rejects, such as a name whose component starts with a dot or ends in `.lock`, so the two readers of one archive could put back different things.
- The `restore.sh` inside an archive says when `jq` is missing, instead of putting every repository back without its `HEAD` and saying nothing about it.

## [0.2.0] - 2026-08-21

### Added

- `doctor` now warns when another machine may still be holding your key. Restoring an ordinary backup leaves the key on the machine the backup came from, and two machines running one key fork your own history. `rad backup move` retires the old key, so a home moved here is fine. The check is called `key copies`, and it can only answer for a home restored by this version or later.
- `doctor` now names the public repositories with changes no other node has yet, so you can see what a dead disk would take with it. The check is called `signed refs propagation`.
- `schedule --recipient` and `schedule --plaintext`: a scheduled backup can encrypt to an age or ssh key, or skip encryption when the destination already encrypts. Neither needs a passphrase file.

### Changed

- `doctor`'s `seeding elsewhere` check is now called `other seeds`, so the name reads the same whether the check passes or fails. If you match on topic names in `--json`, this one changed.

### Fixed

- A crash or a full disk partway through a restore can no longer leave a home holding neither the old identity nor the new one. The key files and `config.json` are written beside their targets and renamed into place.
- `restore` no longer gives up on the whole home because one repository failed. The rest are restored, the failures are named, and the run exits `3`.
- A repository whose restore fails partway no longer leaves an empty repository behind, which later backups would have counted as real.
- `restore` without `git` on PATH now says how many repositories it could not put back, instead of reporting success.
- `restore` checks that the node is still stopped immediately before it writes, not only before it reads the archive. Unpacking a large archive leaves plenty of time for a node to start.
- `restore --force` over another identity now keeps the public half of the displaced key beside the private half it files away. Only the private half survived before; the public half can be recomputed from it, so nothing was ever lost.
- `restore --replay-policies` no longer throws away what `rad` said about each policy. A seeding or following decision that did not go back is named, and the run exits `3`. A restore that put back every repository and not one policy used to exit `0` in silence.
- The copy-paste block in `RESTORE.md` that puts your identity back now refuses to run over a home that already holds a key. It used to print a warning and overwrite the key on the next line.
- `restore.sh` inside an archive no longer claims to have restored policies that its tier never carried.
- A backup no longer fails after the archive is already written. A `.README.txt` that could not be placed beside it, or old archives that could not be pruned, are warnings now instead of an exit `1` over a good archive.
- A repository `git` cannot read no longer stops the whole backup. It is named, carried into the manifest with no refs, and the archive is written and marked incomplete (exit `3`).
- A repository whose visibility `rad` could not report is now treated as private and named in a warning. It used to be taken for public, which left it out of `--repos private`.
- A followed peer with no alias no longer fails the backup's read of the policies database.
- `--stop-node` asks for the archive passphrase before it stops the node, not while the node is down waiting for somebody to find it.
- `--stop-node` now reports when `rad node stop` itself failed, and gives up at once instead of waiting out the whole timeout on a node that was never going to stop.
- The refusal over a home too large for one archive now suggests `--repos private` or `--repos mine`, which do narrow what is carried. It used to suggest splitting the home across several `--repos` runs, which the flag cannot do.
- `diff` against an archive taken with `--repos all` or `--repos seeded` no longer reports every repository that is not your own as gone, on every run. It exits `0` when nothing has changed, so a scheduled `diff` can decide whether tonight's backup is needed.
- `doctor` no longer says an unencrypted archive holds your private key in the clear when the key inside carries its own passphrase. It now says the archive can be read by anyone who holds it, which is true either way.
- `doctor`'s remedy for an unprotected key names the key's real path, instead of `$RAD_HOME/keys/radicle`, which was not a runnable command for anyone who never set `RAD_HOME`.
- `verify --deep` without `git` on PATH says how many bundles it could not open, instead of passing.
- The warnings about a repository `rad` could not describe or `git` could not read no longer promise it a place in the archive when the run was never going to carry it.
- Output a machine consumes (JSON reports, listings, recovery sheets) now fails the run when it cannot be written, instead of exiting `0` over a truncated report. A pipe closed on purpose, as `... | head` does, still counts as success.
- `--dry-run --json` prints a JSON report, like every other `--json`, instead of the human-readable table.
- `create --stdout --json` is refused, instead of writing the archive and the report into the same stream.
- `diff --json` names moved repositories by rid, like every other list in the report, instead of by display name.
- `schedule` no longer accepts a `RAD_BACKUP_PASSPHRASE` exported in your shell as proof that the timer can get a passphrase, because systemd starts the service from its own environment. One that systemd itself holds still counts, so a working timer is not refused.
- A binary or output path containing a space now produces a unit systemd can run and a crontab line a shell can run.
- A recipient holding a character systemd or a shell treats specially (a `$` or `%`, a quote, a backslash) now reaches the scheduled run exactly as you typed it, in both the systemd unit and the printed crontab line.
- `schedule --status` says when systemd could not be asked at all, as over ssh to a headless machine, instead of reporting a running timer as `disabled`.
- The marker lines in a generated systemd unit now say what is true: a unit that keeps them is rewritten by the next `schedule` run, and deleting them is what preserves a hand edit. The environment file, which every run rewrites in full, no longer carries the marker.
- A flag typed before its verb, as in `rad backup --tier full create`, now gets a message saying where the flag belongs, instead of an error that reads as if the flag does not exist.
- Failing to open a recipient-encrypted archive points at `--identity` and the kind of key it was encrypted to, instead of blaming a passphrase that was never involved.
- Write and parse errors name the file they are about.
- A node database that cannot be read is named in the error, instead of a bare `unable to open database file` with no path.
- An archive whose manifest will not parse is named in the error, instead of a bare `expected value at line 1 column 1` with no file attached.
- Reading a node database that has a write-ahead log beside it leaves a `-shm` file in the home, and the run now says so instead of staying silent.
- The manifest records the hostname on macOS and the BSDs, which have neither `/etc/hostname` nor `HOSTNAME` and so recorded nothing at all.
- Counts agree with their nouns, so no line reads "1 repositories".

### Security

- `paper` without `--output` no longer writes the sheet to a path taken from `RAD_BACKUP_DIR`. A recovery sheet carries the secret key, and could land unasked where backups go, which is often a directory synced off the machine.
- A `head` in the manifest is refused unless it really names a ref, rather than being handed to `git symbolic-ref`. A value like `-d` would otherwise reach git as one of its own flags, and `git symbolic-ref` stores whatever it is given without checking, so a value like `refs/../../evil` would write a file next to the repository the next time anything updated that ref. Both `restore` and the shipped `restore.sh` check it now, and the repository still comes back, without its `HEAD`.
- `restore --replay-policies` skips a seeding or following row whose identifier `rad` would read as a flag, and names what it skipped. Those values come out of the archive, and nothing had vouched for them before they reached a command line.
- The shipped `restore.sh` skips a bundle whose name is not a repository id, rather than trusting the name it was handed. `rad backup` already refuses such an archive; the script is what runs when `rad backup` is not there.

## [0.1.0] - 2026-08-16

### Added

- `rad backup`: encrypted archives of a Radicle identity, node state and repositories, in three tiers (`identity`, `state`, `full`) with `--repos` to override what each carries.
- `restore`: staged, digest-checked restores that compare every restored repository with the network before handing back control, so a stale archive cannot fork your peer history.
- `verify` and `verify --deep`: digests, and a proof that the archive really does rebuild the identity it names.
- `doctor`: seven checks on how recoverable an identity currently is, each naming the command that fixes it. Exits `3` when any check fails, so it works as a monitoring probe.
- `diff`: what has changed since the last archive, with no passphrase and no decryption. Exits `3` on drift, so `rad backup diff || rad backup` is a complete scheduling policy.
- `show`: what is inside an archive, as prose or as JSON.
- `ls`: every archive of this identity on disk, newest first, without opening any of them.
- `prune`: the same retention rule as `--keep`, on its own, with `--dry-run`.
- `schedule`: installs and turns on a systemd user timer, and refuses to enable one that has no way to get a passphrase.
- `--dry-run`: what a backup would carry, and roughly how large, writing nothing.
- Every command that reads an archive, except `restore`, can be given none and mean the newest one of this identity it can find, and says which it chose. `restore` asks for the path, because putting the wrong archive back is not something a default should be able to do.
- `move`: a machine-to-machine move that retires the source key only after the archive verifies deeply.
- `paper`: a printable recovery sheet with a QR code, and `--words` for a 24-word mnemonic that `restore --words` reads back.
- Encryption to a passphrase or to age and ssh recipients, with `--plaintext` for archives going straight into a store that encrypts them.
- A recovery path that needs nothing but `tar`, `git` and a POSIX shell: `RESTORE.md` and `restore.sh` ride inside every archive.
- Shell completions (`completions`) and a man page (`man`).
- Reproducible builds: a pinned toolchain, one codegen unit, `SOURCE_DATE_EPOCH` taken from the commit and remapped paths, checked twice over by CI and by the Nix flake.
- Signed releases: `sha256sums.txt` carries an ssh signature that `packaging/release/verify.sh` checks against `packaging/release/allowed_signers`.
- Packages: `.deb` for amd64 and arm64 from a signed apt repository at <https://apt.radicle.tools>, tarballs for Linux, macOS and FreeBSD, a `.zip` for Windows, a crate, and a Nix flake.
- An audit map in `SECURITY.md`: every file that touches a secret and what each has to convince a reviewer of.
- A `rad-restore` symlink to the same binary, so `rad restore <archive>` also works.
